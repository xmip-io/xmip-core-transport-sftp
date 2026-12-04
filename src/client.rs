//! Xmip as the SSH client: connect, exchange the version and the keys,
//! authenticate, and run the SFTP subsystem over one channel. A Send Location
//! puts a file into a directory; a Receive Location lists the directory and
//! reads each file, removing it once its receive cycle accepted it
//! ([`crate::connection`]).

use std::time::Duration;

use net::NetError;
use transport::error::Result;
use transport::pool::{Pooled, alive};
use transport::{Exchange, Pinned, Step, socket};

use ssh::channel::Channel;
use ssh::kex;
use ssh::key::PublicKey;
use ssh::packet::Conn;
use ssh::userauth::{self, Signer};

use crate::subsystem::{self, Sftp};

/// How Xmip proves who it is to the far end.
pub enum Credential {
    /// A password, presented in the clear over the encrypted channel.
    Password(String),
    /// A key, presented by its mechanism's presentation, ssh-key's
    /// (`authenticate::present`; ADR-0068): it offers its algorithm and
    /// public key, then signs the signed data this end lays out for them
    /// (RFC 4252 section 7), so the far end can hold the peer to the key.
    /// The key never reaches the transport.
    Key(Box<dyn Exchange>),
}

/// A key's presentation, stepped as public key user authentication asks:
/// first its offer, then its signature.
struct Stepped(Box<dyn Exchange>);

impl Signer for Stepped {
    fn offer(&mut self) -> ssh::Result<Vec<u8>> {
        said(
            self.0
                .step(&[])
                .map_err(|refused| NetError::new(refused.message))?,
        )
    }

    fn sign(&mut self, signed: &[u8]) -> ssh::Result<Vec<u8>> {
        said(
            self.0
                .step(signed)
                .map_err(|refused| NetError::new(refused.message))?,
        )
    }
}

/// What a step of a key's presentation says, where it says something.
fn said(step: Step) -> ssh::Result<Vec<u8>> {
    match step {
        Step::Send(said) => Ok(said.bytes().to_vec()),
        Step::Done => Err(NetError::new(
            "the key's presentation ended before it signed",
        )),
    }
}

/// A connected, authenticated SSH client, kept between files while the
/// server keeps the connection open: the key exchange and the
/// authentication once, a channel per file.
pub struct Client {
    conn: Conn,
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

    /// Open the subsystem over one channel, run `work`, and close the channel.
    ///
    /// # Errors
    /// Where the channel, the subsystem or `work` failed.
    pub(crate) fn with_subsystem<T>(
        &mut self,
        work: impl FnOnce(&mut Sftp) -> Result<T>,
    ) -> Result<T> {
        let mut channel = Channel::open(&mut self.conn, subsystem::SUBSYSTEM)?;
        let outcome = {
            let mut sftp = Sftp::start(&mut channel)?;
            work(&mut sftp)?
        };
        channel.close()?;
        Ok(outcome)
    }

    /// Put `outgoing`'s body into the directory as `name`, as it is read.
    ///
    /// # Errors
    /// Where the body could not be read, or the subsystem refused the put.
    pub fn put(&mut self, name: &str, outgoing: &transport::Outgoing<'_>) -> Result<()> {
        self.with_subsystem(|sftp| sftp.put(name, outgoing))
    }
}
