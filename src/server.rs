//! The in-process far end: a minimal SSH server that offers the `sftp`
//! subsystem over a directory held in memory, so the transport is both ends
//! of one exchange on this machine (ADR-0051). It is not a general SSH
//! server — one channel at a time per connection, one directory to a user —
//! which is all a loopback and the System Tests need. A login is admitted
//! only where the [`Check`] the server is handed admits it (`net::login`):
//! a password, which `identity/password` proves, or a key whose
//! signature verified, which `identity_ssh_key::authenticate` says is the user's or
//! not — authenticators a transport does not link. A client that keeps its connection
//! opens a channel per file, and each is served in turn until the client
//! hangs up; [`serving`] serves every client a listener accepts at once,
//! over one shared directory, and [`serving_each`] each over the directory
//! of the user it authenticated as.

use std::net::TcpStream;
use std::ops::Deref;
use std::sync::{Mutex, PoisonError};

use ed25519_dalek::SigningKey;

use net::login::Check;
use transport::concurrent::Concurrent;
use transport::error::Result;

use ssh::channel::Channel;
use ssh::kex;
use ssh::packet::Conn;
use ssh::userauth::{self, Authenticated};

use crate::directory;
use crate::subsystem::{self, Files};

/// What one served connection left behind: the files, and who the peer was.
#[derive(Debug)]
pub struct Served {
    /// The directory as it stands after the exchange.
    pub files: Files,
    /// Who authenticated and how.
    pub who: Authenticated,
    /// The session identifier the public-key signature was made over.
    pub session_id: Vec<u8>,
}

/// Serve one connection on `stream`, signing as `host`, over `files`, a
/// login admitted where `check` admits it: its channels one after
/// another until the client hangs up.
///
/// # Errors
/// Where the key exchange, the authentication, the first channel or a
/// subsystem failed.
pub fn serve(stream: TcpStream, host: &SigningKey, files: Files, check: &Check) -> Result<Served> {
    serve_channels(stream, host, files, (usize::MAX, check))
}

/// [`serve`], and hang up after `most` channels: a far end that goes away
/// while its client would carry on.
///
/// # Errors
/// As [`serve`].
pub fn serve_channels(
    stream: TcpStream,
    host: &SigningKey,
    files: Files,
    (most, check): (usize, &Check),
) -> Result<Served> {
    let held = Mutex::new(directory::Directory::new(files));
    let (who, session_id) = serve_directory(stream, host, &held, (most, check))?;
    Ok(Served {
        files: held
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .files,
        who,
        session_id,
    })
}

/// Serve one connection on `stream` over `held`, a directory other
/// connections may be serving at the same time: its channels one after
/// another, at most `most`, until the client hangs up, a login admitted
/// where `check` admits it. Who authenticated, and the session
/// identifier.
///
/// # Errors
/// As [`serve`].
pub fn serve_directory(
    stream: TcpStream,
    host: &SigningKey,
    held: &Mutex<directory::Directory>,
    (most, check): (usize, &Check),
) -> Result<(Authenticated, Vec<u8>)> {
    serve_chosen(stream, host, |_| held, (most, check))
}

/// Serve one connection on `stream` over the directory `chosen` gives the
/// user who authenticated — a name the check admitted with its password or
/// with its key — its channels one after another, at most `most`.
fn serve_chosen<D: Deref<Target = Mutex<directory::Directory>>>(
    stream: TcpStream,
    host: &SigningKey,
    chosen: impl FnOnce(&str) -> D,
    (most, check): (usize, &Check),
) -> Result<(Authenticated, Vec<u8>)> {
    let mut conn = Conn::new(stream)?;
    let peer = conn.banner(kex::IDENTIFICATION)?;
    let exchanged = kex::server(&mut conn, host, &peer, kex::IDENTIFICATION)?;
    let who = userauth::serve(&mut conn, &exchanged.session_id, &**check)?;
    let held = chosen(&who.user);
    let held = &*held;
    let mut channel = Channel::accept(&mut conn, subsystem::SUBSYSTEM)?;
    directory::serve(&mut channel, held)?;
    channel.close()?;
    // A channel that does not open is the client gone: the connection ends
    // there, as the one before it did.
    for _ in 1..most {
        let Ok(mut channel) = Channel::accept(&mut conn, subsystem::SUBSYSTEM) else {
            break;
        };
        directory::serve(&mut channel, held)?;
        channel.close()?;
    }
    Ok((who, exchanged.session_id))
}

/// Serve every client `listener` accepts at once over `shared`, signing as
/// `host`, each read given up after `timeout`: one server several
/// receiving nodes race at (ADR-0024, amendment 2026-10-13), a login
/// admitted where `check` admits it. Dropped, it stops accepting;
/// stopped (`Concurrent::stop`), it has once the call returns.
///
/// # Errors
/// Where the listener's address could not be read.
pub fn serving(
    listener: std::net::TcpListener,
    host: SigningKey,
    shared: directory::Shared,
    (timeout, check): (Option<std::time::Duration>, Check),
) -> Result<Concurrent> {
    Concurrent::start(listener, "sftp-session", move |stream| {
        if transport::socket::settle(&stream, timeout).is_ok() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a session that fails ends its own client's connection, which that \
                          client is told by, and the others are served on"
            )]
            let _ = serve_directory(stream, &host, &shared, (usize::MAX, &check));
        }
    })
}

/// Serve every client `listener` accepts at once, each over the directory
/// `of` gives the user it authenticated as, signing as `host`, each read
/// given up after `timeout`: one server whose every account has a directory
/// of its own, as a trading Party's server gives each Party one — the
/// System Tests' receiving far ends, each Send Port a user of its own
/// (ADR-0028, amendments 2026-11-22 and 2026-11-25). A password or a key is admitted
/// where `check` admits it for the user it names, so no directory is
/// chosen by a name nothing checked. Dropped, it stops accepting; stopped
/// (`Concurrent::stop`), it has once the call returns.
///
/// # Errors
/// Where the listener's address could not be read.
pub fn serving_each(
    listener: std::net::TcpListener,
    host: SigningKey,
    of: impl Fn(&str) -> directory::Shared + Send + Sync + 'static,
    (timeout, check): (Option<std::time::Duration>, Check),
) -> Result<Concurrent> {
    Concurrent::start(listener, "sftp-session", move |stream| {
        if transport::socket::settle(&stream, timeout).is_ok() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a session that fails ends its own client's connection, which that \
                          client is told by, and the others are served on"
            )]
            let _ = serve_chosen(stream, &host, &of, (usize::MAX, &check));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Client, Credential};
    use identity::authenticate::present::Presenter as _;
    use ssh::key::{ECDSA_P256, ED25519, RSA};
    use ssh::private_key::PrivateKey;
    use std::net::TcpListener;
    use std::time::Duration;
    use transport::Configured;
    use transport::claim::Claimant;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// The key a test draws of `key_type`, and its presentation.
    fn drawn(key_type: &str) -> (PrivateKey, Credential) {
        let key = PrivateKey::drawn(key_type);
        let credential = Credential::Key(crate::fixture::signing(&key));
        (key, credential)
    }

    /// Each key type ssh-key presents signs in, the far end holding the
    /// peer to its key: the signature algorithm and the key the
    /// presentation offers are what goes on the wire.
    #[test]
    fn a_client_puts_a_file_and_the_far_end_keeps_it_with_the_peers_key() {
        for key_type in [ED25519, ECDSA_P256, RSA] {
            let host = kex::fresh_ed25519();
            let (auth, credential) = drawn(key_type);
            let check = crate::fixture::keyed("xmip", &auth);
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("addr").to_string();
            let far = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                stream.set_read_timeout(Some(secs(5))).expect("timeout");
                serve(stream, &host, Files::new(), &check)
            });
            let mut client = Client::connect(
                &address,
                "xmip",
                Some(credential),
                (Some(secs(5)), &transport::Pinned::in_memory()),
            )
            .expect("connect");
            let one = transport::Outgoing::held(b"one exchange");
            client
                .place("", &Claimant::process(), "probe.bin", &one)
                .expect("put");
            // Hung up, so the far end stops waiting for another channel.
            drop(client);
            let served = far.join().expect("thread").expect("served");
            assert_eq!(
                served.files.get("probe.bin").expect("kept"),
                b"one exchange"
            );
            assert_eq!(served.who.user, "xmip");
            assert_eq!(
                served.who.fingerprint,
                Some(auth.public().fingerprint()),
                "{key_type}"
            );
        }
    }

    #[test]
    fn a_client_harvests_a_populated_directory_and_leaves_it_empty() {
        let host = kex::fresh_ed25519();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(secs(5))).expect("timeout");
            let mut files = Files::new();
            files.insert("a.edi".to_string(), b"first".to_vec());
            files.insert("b.edi".to_string(), b"second".to_vec());
            serve(stream, &host, files, &crate::fixture::check())
        });
        let near = crate::fixture::near(address.clone()).timing_out_after(secs(5));
        let found = transport::Transport::receive(&near).expect("found");
        assert!(
            found.is_empty(),
            "taken by the listing after the one that found it"
        );
        let mut taken = transport::Transport::receive(&near)
            .expect("harvest")
            .into_iter()
            .map(|one| one.taken().expect("taken"))
            .collect::<Vec<_>>();
        taken.sort_by(|a, b| a.origin_uri.cmp(&b.origin_uri));
        // Hung up, so the far end stops waiting for another channel.
        drop(near);
        let served = far.join().expect("thread").expect("served");
        let [first, second] = taken.as_slice() else {
            panic!("two taken: {taken:?}");
        };
        assert_eq!(first.origin_uri, format!("sftp://{address}/a.edi"));
        assert_eq!(first.bytes, b"first");
        assert_eq!(second.bytes, b"second");
        assert!(served.files.is_empty(), "harvested files are removed");
        assert!(served.who.fingerprint.is_none(), "a password keeps no key");
    }

    #[test]
    fn a_large_file_crosses_whole_through_many_write_chunks() {
        let host = kex::fresh_ed25519();
        let (auth, credential) = drawn(ED25519);
        let check = crate::fixture::keyed("xmip", &auth);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(secs(10))).expect("timeout");
            serve(stream, &host, Files::new(), &check)
        });
        let payload = transport::payload::patterned(200_000);
        let mut client = Client::connect(
            &address,
            "xmip",
            Some(credential),
            (Some(secs(10)), &transport::Pinned::in_memory()),
        )
        .expect("connect");
        let big = transport::Outgoing::held(&payload);
        client
            .place("", &Claimant::process(), "big.bin", &big)
            .expect("put");
        // Hung up, so the far end stops waiting for another channel.
        drop(client);
        let served = far.join().expect("thread").expect("served");
        assert_eq!(served.files.get("big.bin").expect("kept"), &payload);
    }

    #[test]
    fn a_key_that_signs_for_a_user_it_is_not_enrolled_for_is_turned_down() {
        let host = kex::fresh_ed25519();
        let (auth, credential) = drawn(ED25519);
        let check = crate::fixture::keyed("orders", &auth);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(secs(5))).expect("timeout");
            serve(stream, &host, Files::new(), &check).map(|served| served.who)
        });
        let Err(refused) = Client::connect(
            &address,
            "payroll",
            Some(credential),
            (Some(secs(5)), &transport::Pinned::in_memory()),
        ) else {
            panic!("a key enrolled for another user logged in");
        };
        assert!(refused.message.contains("turned"), "{refused}");
        assert!(far.join().expect("thread").is_err(), "no directory served");
    }

    /// The one secret a test sets, or none.
    struct One(Option<xcore::Secret>);

    impl xcore::Secrets for One {
        fn secret(
            &self,
            _name: &xcore::SecretName,
        ) -> std::result::Result<Option<xcore::Secret>, xcore::Failure> {
            Ok(self.0.clone())
        }
    }

    /// A far end admitting what `check` admits, once, and who it served.
    fn far_end(check: Check) -> (String, std::thread::JoinHandle<Result<Served>>) {
        let host = kex::fresh_ed25519();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(secs(5))).expect("timeout");
            serve(stream, &host, Files::new(), &check)
        });
        (address, far)
    }

    /// The Location's own secret goes out as its kind says, each by its
    /// mechanism's presenter in the form sftp names (`Configured::OWN`): a
    /// key in public key authentication, a password in a login, for the
    /// address's user; and one not set is said so.
    #[test]
    fn a_location_presents_the_key_or_password_its_secret_holds_and_says_one_not_set() {
        use transport::{Configured as _, Secured, Transport as _};
        let name = xcore::SecretName::new("partner-x.sftp").expect("a name");
        let unset = Secured::new(name.clone(), std::sync::Arc::new(One(None)));
        let near = crate::SftpTransport::new("127.0.0.1:9")
            .presenting(crate::fixture::own(unset))
            .expect("kept");
        let refused = near.send("probe.bin", b"x").expect_err("not set");
        assert!(
            refused.message.contains("'partner-x.sftp' is not set"),
            "{refused}"
        );

        let auth = PrivateKey::drawn(RSA);
        let password = transport::secured::Kept::drawn();
        for (kind, value, check) in [
            (
                xcore::SecretKind::Key,
                auth.written(),
                crate::fixture::keyed("party", &auth),
            ),
            (
                xcore::SecretKind::Password,
                password.clone(),
                net::login::only("party", password.as_str()),
            ),
        ] {
            let secret = xcore::Secret::new(name.clone(), kind, value.into_bytes());
            let set = Secured::new(
                name.clone(),
                std::sync::Arc::new(One(Some(secret.expect("a secret")))),
            );
            let (address, far) = far_end(check);
            let near = crate::SftpTransport::new(address)
                .logging_in_as("party")
                .timing_out_after(secs(5))
                .presenting(crate::fixture::own(set))
                .expect("kept");
            near.send("probe.bin", b"presented").expect("sent");
            drop(near);
            let served = far.join().expect("thread").expect("served");
            assert_eq!(served.who.user, "party");
            let expected = (kind == xcore::SecretKind::Key).then(|| auth.public().fingerprint());
            assert_eq!(served.who.fingerprint, expected, "{kind}");
        }
    }

    /// A Party's key under `ssh-key` logs in as the user its identity's
    /// value names, never the address's, and a secret of another kind
    /// under it is refused without its value said (ADR-0019, clause 3,
    /// amendments 2026-12-03 and 2026-12-04).
    #[test]
    fn a_partys_key_logs_in_as_its_user_and_never_says_its_secret() {
        use transport::secured::Kept;
        use transport::{Configured as _, Presented, Presenting, Transport as _};
        let auth = PrivateKey::drawn(ECDSA_P256);
        let kept = std::sync::Arc::new(Kept::default());
        let pem = auth.written();
        kept.set("party-x.sftp", xcore::SecretKind::Key, &pem);
        let [form] = crate::fixture::Keyed.forms() else {
            panic!("the key's form alone");
        };
        let keyed = |secret: &str| {
            let by: transport::presenting::By = (std::sync::Arc::new(crate::fixture::Keyed), *form);
            let held = Presented::new("party-x-user", kept.secured(secret), vec![by]);
            Presenting::party("party-x", vec![held]).expect("an identity")
        };
        let party = keyed("party-x.sftp");
        assert!(!format!("{party:?}").contains(&pem), "{party:?}");
        let (address, far) = far_end(crate::fixture::keyed("party-x-user", &auth));
        let near = crate::SftpTransport::new(address)
            .logging_in_as("orders")
            .timing_out_after(secs(5))
            .presenting(party)
            .expect("kept");
        near.send("probe.bin", b"keyed")
            .expect("sent as the Party's user");
        drop(near);
        let served = far.join().expect("thread").expect("served");
        assert_eq!(served.who.user, "party-x-user");
        assert_eq!(served.who.fingerprint, Some(auth.public().fingerprint()));

        let drawn = Kept::drawn();
        kept.set("party-x.typed", xcore::SecretKind::Password, &drawn);
        let near = crate::SftpTransport::new("127.0.0.1:9")
            .presenting(keyed("party-x.typed"))
            .expect("kept");
        let refused = near
            .send("probe.bin", b"x")
            .expect_err("a password under ssh-key");
        assert!(!refused.message.contains(&drawn), "{refused}");
        assert!(
            refused
                .message
                .contains("'party-x.typed' is a password, and sftp presents a key"),
            "{refused}"
        );
    }

    /// An identity handed that goes out in neither of SSH's frames is
    /// refused, never passed over for the password the transport was built
    /// with.
    #[test]
    fn an_identity_in_no_frame_sftp_carries_is_refused_in_words() {
        use transport::secured::Kept;
        use transport::{Configured as _, Frame, Transport as _};
        let kept = std::sync::Arc::new(Kept::default());
        let party = kept.party("party-x", &[(Frame::Sasl, "party-x-user", "party-x.sasl")]);
        let near = crate::SftpTransport::new("127.0.0.1:9")
            .with_password("built")
            .presenting(party)
            .expect("kept");

        let refused = near.send("probe.bin", b"x").expect_err("no frame");

        assert!(
            refused
                .message
                .contains("the Party 'party-x' goes out neither in SSH public key"),
            "{refused}"
        );
    }
}
