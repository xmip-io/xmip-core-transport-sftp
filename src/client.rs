//! Xmip as the SSH client: connect, exchange the version and the keys,
//! authenticate, and run the SFTP subsystem over one channel. A Send Location
//! puts a file in place in a directory ([`crate::placing`]); a Receive
//! Location lists the directory and reads each file, removing it once its
//! receive cycle accepted it ([`crate::connection`]).

use std::fmt;
use std::time::Duration;

use net::NetError;
use transport::error::Result;
use transport::pool::{Pooled, alive};
use transport::{Exchange, Pinned, Step, Zeroizing, socket};

use ssh::channel::Channel;
use ssh::kex;
use ssh::key::PublicKey;
use ssh::packet::Conn;
use ssh::userauth::{self, Signer};

use crate::subsystem::{self, Sftp};

/// How Xmip proves who it is to the far end.
pub enum Credential {
    /// A password, presented in the clear over the encrypted channel.
    Password(Zeroizing<String>),
    /// A key, presented by its mechanism's presentation, ssh-key's
    /// (`identity::authenticate::present`; ADR-0068): it offers its algorithm and
    /// public key, then signs the signed data this end lays out for them
    /// (RFC 4252 section 7), so the far end can hold the peer to the key.
    /// The key never reaches the transport.
    Key(Box<dyn Exchange>),
}

/// Which kind it is, never the secret.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.debug_tuple("Password").finish_non_exhaustive(),
            Self::Key(_) => f.debug_tuple("Key").finish_non_exhaustive(),
        }
    }
}

/// A key's presentation, stepped as public key user authentication asks:
/// first its offer, then its signature.
struct Stepped(Box<dyn Exchange>);

impl Signer for Stepped {
    fn offer(&mut self) -> ssh::Result<Vec<u8>> {
        self.said(&[])
    }

    fn sign(&mut self, signed: &[u8]) -> ssh::Result<Vec<u8>> {
        self.said(signed)
    }
}

impl Stepped {
    /// What the presentation says to `challenge`, where it says something.
    fn said(&mut self, challenge: &[u8]) -> ssh::Result<Vec<u8>> {
        let step = self
            .0
            .step(challenge)
            .map_err(|refused| NetError::new(refused.message))?;
        match step {
            Step::Send(said) => Ok(said.bytes().to_vec()),
            Step::Done => Err(NetError::new(
                "the key's presentation ended before it signed",
            )),
        }
    }
}

/// A connected, authenticated SSH client, kept between files while the
/// server keeps the connection open: the key exchange and the
/// authentication once, a channel per file.
pub struct Client {
    conn: Conn,
}

/// The socket alone: the connection's keys say nothing.
impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("socket", self.conn.socket())
            .finish_non_exhaustive()
    }
}

impl Pooled for Client {
    /// While the server has not closed the connection. Each file's channel
    /// is closed from both ends before the client is kept.
    fn usable(&mut self) -> bool {
        alive(self.conn.socket())
    }
}

impl Client {
    /// Connect to `address`, exchange keys, hold the server's host key to the
    /// one `pins` keeps for `sftp://<address>` — pinning it on first
    /// contact (ADR-0019, amendment 2026-10-28) — and only then authenticate
    /// as `user`, so no secret reaches a server that is not the one it
    /// was. With no `credential` it presents nothing (the `none` method),
    /// which a server that checks who logs in turns down.
    ///
    /// # Errors
    /// Where the connection, the key exchange or the authentication failed,
    /// or the server presented a host key other than the one pinned for it.
    pub fn connect(
        address: &str,
        user: &str,
        credential: Option<Credential>,
        (timeout, pins): (Option<Duration>, &Pinned),
    ) -> Result<Self> {
        let stream = socket::connect_tcp(address, timeout)?;
        socket::settle(&stream, timeout)?;
        let mut conn = Conn::new(stream)?;
        let peer = conn.banner(kex::IDENTIFICATION)?;
        let exchanged = kex::client(&mut conn, kex::IDENTIFICATION, &peer)?;
        let host = PublicKey::parse(&exchanged.host_key)?;
        pins.hold(
            &format!("sftp://{address}"),
            &host.fingerprint().to_string(),
        )?;
        userauth::request_service(&mut conn)?;
        match credential {
            Some(Credential::Password(secret)) => userauth::password(&mut conn, user, &secret)?,
            Some(Credential::Key(presentation)) => {
                let mut signer = Stepped(presentation);
                userauth::public_key(&mut conn, user, &exchanged.session_id, &mut signer)?;
            }
            None => userauth::none(&mut conn, user)?,
        }
        Ok(Self { conn })
    }

    /// Open the subsystem over one channel working in `directory`, a path
    /// from where the login lands — empty for there — run `work`, and close
    /// the channel. A send puts its file in place on one
    /// ([`Self::place`]).
    ///
    /// # Errors
    /// Where the channel, the subsystem or `work` failed.
    pub(crate) fn with_subsystem<T>(
        &mut self,
        directory: &str,
        work: impl FnOnce(&mut Sftp<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        let mut channel = Channel::open(&mut self.conn, subsystem::SUBSYSTEM)?;
        let outcome = {
            let mut sftp = Sftp::start(&mut channel, directory)?;
            work(&mut sftp)?
        };
        channel.close()?;
        Ok(outcome)
    }
}
