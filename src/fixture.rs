//! The one login the tests' far ends check and their near ends present: a
//! user, and a password minted for the test run; or a user and a key a
//! test drew, presented by a stand-in for ssh-key's presenter.

use std::sync::{Arc, LazyLock};

use identity::authenticate::AuthenticateError;
use identity::authenticate::present::{Identity, Presenter};
use net::login::{self, Check};
use ssh::private_key::PrivateKey;
use transport::stand_in::StandIn;
use transport::{Channel, Configured, Exchange, Form, Frame, Presenting, Said, Secured, Step};
use xcore::{Mechanism, SecretKind};

use crate::SftpTransport;

/// The user the tests log in as.
pub(crate) const USER: &str = "party";

/// The password, drawn once a run.
pub(crate) static SECRET: LazyLock<String> =
    LazyLock::new(|| codec::hex::encode(&codec::random::array::<32>()));

/// What a test's far end is handed: the one login.
pub(crate) fn check() -> Check {
    login::only(USER, SECRET.as_str())
}

/// What a test's far end is handed where its near end logs in as `user`
/// with `key`: that key enrolled for that user alone.
pub(crate) fn keyed(user: &str, key: &PrivateKey) -> Check {
    login::only_key(user, key.public().blob())
}

/// A near end for `address` presenting the one login.
pub(crate) fn near(address: impl Into<String>) -> SftpTransport {
    SftpTransport::new(address)
        .logging_in_as(USER)
        .with_password(SECRET.as_str())
}

/// A presentation of `key` as SSH public key authentication steps it: its
/// offer, then a signature over whatever it is handed.
pub(crate) fn signing(key: &PrivateKey) -> Box<dyn Exchange> {
    Box::new(Signs {
        key: key.clone(),
        offered: false,
    })
}

/// The Location's own secret `secured`, going out in each form sftp
/// presents it in, as the runtime hands it: a key by [`Keyed`], a password
/// by a stand-in.
pub(crate) fn own(secured: Secured) -> Presenting {
    let [key, password] = SftpTransport::OWN else {
        panic!("sftp presents its own secret in two forms");
    };
    Presenting::own(
        secured,
        vec![
            (Arc::new(Keyed), *key),
            (Arc::new(StandIn::new(password.frame)), *password),
        ],
    )
}

/// A stand-in for ssh-key's presenter, which a transport's tests never link
/// (ADR-0068): it reads the key its secret holds and signs what it is
/// handed, so SSH's framing is proven here and what is signed is ssh-key's
/// to check.
pub(crate) struct Keyed;

impl Presenter for Keyed {
    fn mechanism(&self) -> Mechanism {
        transport::stand_in::mechanism()
    }

    /// The key's form alone, the first sftp presents its own secret in.
    fn forms(&self) -> &'static [Form] {
        SftpTransport::OWN.get(..1).unwrap_or_default()
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form.frame != Frame::Ssh {
            return Err(identity::authenticate::present::unpresented(
                &self.mechanism(),
                form,
            ));
        }
        let pem = identity.held(SecretKind::Key, "stand-in")?;
        let key =
            PrivateKey::read(pem).map_err(|refused| AuthenticateError::new(refused.message))?;
        Ok(signing(&key))
    }
}

/// One stand-in presentation: the offer, then a signature.
struct Signs {
    key: PrivateKey,
    offered: bool,
}

impl Exchange for Signs {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let said = if self.offered {
            self.key.sign(challenge)
        } else {
            self.offered = true;
            self.key.offer()
        };
        Ok(Step::Send(Said::new(said)))
    }
}
