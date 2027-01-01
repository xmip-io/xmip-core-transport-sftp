#![forbid(unsafe_code)]
// SFTP packets from the far end are wire input: arithmetic and indexing on
// them are checked.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that arrive as files over SFTP. One file is one Stream, the peer
//! that put it kept beside it.
//!
//! SFTP is a file transfer that rides inside SSH rather than beside it: the
//! SSH transport layer (RFC 4253) exchanges keys and encrypts the line, user
//! authentication (RFC 4252) proves who is calling, one session channel
//! (RFC 4254) carries the `sftp` subsystem, and over that byte stream the
//! SFTP protocol (draft-ietf-secsh-filexfer-02, version 3) opens, writes,
//! reads, lists and removes files. Both work in the directory the address
//! names, `in` of `sftp://user@host/in`, a path from where the login lands
//! ([`subsystem`]). A Send Location connects and puts a file in place there,
//! written beside its target and renamed over it once whole ([`placing`]),
//! so a Party's poller never takes it half written; a Receive Location
//! connects, lists the directory and hands
//! each file back unread, read as the runtime asks and removed only when its
//! receive cycle accepted it ([`connection`]); a refused file is left where
//! it lies and not received again while it is unchanged. Everything up to
//! the subsystem is SSH, and is `xmip-core-library-ssh`'s; the SFTP protocol
//! is this crate's.
//!
//! This transport is its own far end (ADR-0051): the [`Loopback`] far end is
//! a minimal in-process SSH server that serves the subsystem from a directory
//! held in memory, so one exchange runs both ways on this machine. It is a
//! real handshake — Curve25519 key exchange, an Ed25519 host key, `aes256-ctr`
//! with `hmac-sha2-256` — not a stub; what it is not is a general server.
//! It links no authenticator — identity presentation is not a transport's
//! (`architecture.toml`) — and admits a login only where the check it is
//! handed (`net::login::Check`) admits it: a password, or a key whose
//! signature verified, for the user it names. The loopback's checks the one
//! password its own near end was built with, the System Tests' asks
//! `identity/password` and `identity_ssh_key::authenticate`.
//!
//! **Outward it presents through the mechanisms' presenters** (ADR-0019
//! clause 3 and ADR-0068, amendments 2026-12-04): a key by ssh-key's, in
//! SSH public key user authentication, which offers its algorithm and
//! public key and signs the signed data this end lays out
//! ([`Credential::Key`]); a password by password's, in a login. The
//! Location's own secret goes out in either ([`Configured::OWN`]), its kind
//! choosing. The transport frames the requests and never holds the key;
//! until 2026-12-04 it read an Ed25519 key from its secret and signed
//! with it here.
//!
//! Where the client authenticated by a public key, the far end promotes the
//! peer onto the arrival for the identity gate that follows: the origin URI
//! carries the key's fingerprint as `ssh.key`, the user as `ssh.user`, and the
//! signature and the signed data it covers (RFC 4252 section 7, the session
//! identifier first) as `ssh.signature` and `ssh.session` — the vocabulary
//! `xmip-core-identity-ssh-key` and `-username` read, each name declared once
//! in `context::property`, and what `xmip-core-identity-ssh-key` checks
//! the signature over. Until 2026-09-28 `ssh.session` carried the session
//! identifier alone, which no signature covers, so the gate could never
//! verify a key an SFTP arrival presented. A password authentication carries
//! only `ssh.user`.
//!
//! What is not here: only `aes256-ctr` with `hmac-sha2-256` is offered, so a
//! peer that will speak nothing else cannot connect; and the far end's
//! subsystem holds each directory whole in memory, a file no larger than
//! `net::MAX_BODY`.
//!
//! **A server's host key is pinned on first contact** (ADR-0019, amendment
//! 2026-10-28): the first key `sftp://<host:port>` presents is kept, with no
//! confirmation step, and a later different one is refused before any
//! credential is presented ([`Client::connect`], `transport::Pinned`). A
//! node keeps its pins under its data directory, so a restart holds a
//! server to the key it presented before; until 2026-10-28 the host key
//! was taken as presented.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "default")]
pub mod connection;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod directory;
#[cfg(test)]
mod fixture;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
mod packet;
#[cfg(feature = "default")]
pub mod placing;
#[cfg(feature = "default")]
pub mod server;
#[cfg(feature = "default")]
pub mod site;
#[cfg(feature = "default")]
pub mod subsystem;

#[cfg(feature = "default")]
use std::fmt;
#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::{Client, Credential};
#[cfg(feature = "default")]
pub use connection::Connection;
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use server::{Served, serving, serving_each};
#[cfg(feature = "default")]
pub use site::SftpSite;
#[cfg(feature = "default")]
pub use subsystem::Stamp;
#[cfg(feature = "default")]
use subsystem::pieces;
#[cfg(feature = "default")]
use transport::claim::{Claimant, Claiming, Held, Site, Sited};
#[cfg(feature = "default")]
use transport::error::{Result, TransportError};
#[cfg(feature = "default")]
use transport::file_name::Naming;
#[cfg(feature = "default")]
use transport::loopback::LOOPBACK_TIMEOUT;
#[cfg(feature = "default")]
use transport::{
    Arrived, Channel, Configured, Directions, Form, Frame, NodeStart, Pinned, Pool, Presenting,
    ResourceClaim, Transport, Zeroizing,
};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// Speak SFTP as a client, and stand up an in-process far end.
#[cfg(feature = "default")]
pub struct SftpTransport {
    endpoint: String,
    /// Who it logs in as: the address's user, no one where it names none.
    user: String,
    /// The password a test or a tool built it to present; nothing where it
    /// was given none, which a server that checks who logs in turns down.
    password: Option<Zeroizing<String>>,
    /// The identity it is handed, read as it connects: a key or a
    /// password, presented in place of `password` by its mechanism's
    /// presenter — the Location's own secret, a Party's (ADR-0019,
    /// amendment 2026-10-29, and clause 3, amendments 2026-12-03 and
    /// 2026-12-04).
    presenting: Option<Presenting>,
    /// How a send names the file it puts: its Location's `name` pattern.
    naming: Naming,
    timeout: Option<Duration>,
    /// The host keys its servers are held to, pinned on first contact: the
    /// node's, kept under its data directory, where the runtime built it.
    pins: Arc<Pinned>,
    /// The connections a send puts on and a receive harvests on, keys
    /// exchanged and authenticated once per server and kept, lent to a
    /// receive until its arrivals have their verdicts.
    clients: Pool<Connection>,
    /// The claims made here, the stability check's memory, the files this
    /// Location refused — the node process's, so a node started again
    /// receives them once more — and those waiting to go back.
    claiming: Claiming<Stamp>,
}

/// Everything but the password's value: only whether it has one.
#[cfg(feature = "default")]
impl fmt::Debug for SftpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpTransport")
            .field("endpoint", &self.endpoint)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "(set)"))
            .field("presenting", &self.presenting)
            .field("naming", &self.naming)
            .field("timeout", &self.timeout)
            .field("pins", &self.pins)
            .field("clients", &self.clients)
            .field("claiming", &self.claiming)
            .finish()
    }
}

#[cfg(feature = "default")]
impl SftpTransport {
    /// Speak to the server at `endpoint` — `sftp://host:port/dir` or
    /// `host:port` — as no one, presenting nothing, until
    /// [`Self::logging_in_as`], [`Self::with_password`] or the identity it is
    /// handed ([`Configured::presenting`]).
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            user: String::new(),
            password: None,
            presenting: None,
            naming: Naming::default(),
            timeout: None,
            pins: Arc::new(Pinned::in_memory()),
            clients: Pool::new(),
            claiming: Claiming::new(Claimant::process()),
        }
    }

    /// The claimed files this Location could not return yet: each by its
    /// claimed name, and why. Each goes back as soon as its name is free.
    #[must_use]
    pub fn held(&self) -> Vec<Held> {
        self.claiming.held()
    }

    /// Authenticate as this user.
    #[must_use]
    pub fn logging_in_as(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    /// Authenticate with this password.
    #[must_use]
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(Zeroizing::new(password.into()));
        self
    }

    /// Both ends on this machine: an ephemeral local port, the loopback
    /// timeout, and the user `xmip` with a password drawn for this pair,
    /// never one written down, which its far end admits alone. A key goes
    /// out by ssh-key's presenter, which a transport never links (ADR-0068).
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0")
            .logging_in_as("xmip")
            .with_password(codec::hex::encode(&codec::random::array::<16>()))
            .timing_out_after(LOOPBACK_TIMEOUT)
    }

    /// The authority `endpoint` names, or `endpoint` itself where it is bare.
    fn authority(&self) -> &str {
        Target::under(Self::SCHEMES, &self.endpoint)
            .map_or(self.endpoint.as_str(), |named| named.authority())
    }

    /// The directory `endpoint` names, `in` of `sftp://host/in`, a path from
    /// where the login lands; empty where it names none. A receive lists it
    /// and a send to its server puts its file there, as FTP changes to its
    /// own (open problem 262).
    fn directory(&self) -> &str {
        Target::under(Self::SCHEMES, &self.endpoint).map_or("", |named| named.path())
    }

    /// Where a target names the server and file — `sftp://host/dir/name` — or
    /// is a name alone on this transport's server, its folder kept; the
    /// empty target, a Send Location's, names its server alone.
    fn resolve<'a>(&'a self, target: &'a str) -> (&'a str, &'a str) {
        Target::under(Self::SCHEMES, target).map_or_else(
            || (self.authority(), target),
            |named| (named.authority(), named.path()),
        )
    }

    /// Who it logs in as now, and what it authenticates with, read at this
    /// connection: the identity it is handed, each through its mechanism's
    /// presenter — a Party's key, presented in SSH public key user
    /// authentication, before its password, for the user its identity's
    /// value names; the Location's own secret, whose kind decides, for the
    /// address's user — else the password it was built with, nothing where
    /// it has none.
    fn presented(&self) -> Result<(String, Option<Credential>)> {
        let Some(presenting) = self.presenting.as_ref() else {
            return Ok((
                self.user.clone(),
                self.password.clone().map(Credential::Password),
            ));
        };
        let Some((presented, _)) = presenting
            .framed(Frame::Ssh)
            .or_else(|| presenting.framed(Frame::Login))
        else {
            return Err(TransportError::permanent(format!(
                "{} goes out neither in SSH public key authentication nor in a login, which \
                 sftp carries",
                presenting.whose()
            )));
        };
        // SSH encrypts the line, and the server's host key is held to its
        // pin before anything is presented (`Client::connect`).
        let channel = Channel::protected();
        let (form, presentation) = presented.exchange_held(&self.user, &channel, "sftp")?;
        let credential = if form.frame == Frame::Ssh {
            Credential::Key(presentation)
        } else {
            Credential::Password(Zeroizing::new(presented.said_text_by(
                form,
                presentation,
                "sftp",
            )?))
        };
        Ok((presented.user(&self.user).to_string(), Some(credential)))
    }

    /// Connect and authenticate, as both `send` and `receive` do.
    fn connect(&self, address: &str) -> Result<Client> {
        let (user, credential) = self.presented()?;
        Client::connect(address, &user, credential, (self.timeout, &self.pins))
    }
}

#[cfg(feature = "default")]
impl Configured for SftpTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// A key or a password: a Party's identity presented in SSH public key
    /// user authentication, preferred, or in a login, each logging in as
    /// the user its value names.
    const FRAMES: &'static [Frame] = &[Frame::Ssh, Frame::Login];

    /// The Location's own secret, as the address's user: a key in SSH
    /// public key user authentication (RFC 4252 section 7), by ssh-key's
    /// presenter, or a password in a login, by password's — the secret's
    /// kind choosing as each connection is made
    /// (`transport::Presented::exchange_held`).
    const OWN: &'static [Form] = &[
        Form::new(Frame::Ssh, ssh::userauth::PUBLICKEY),
        Form::new(Frame::Login, ""),
    ];

    /// The whole address: its user part is the user it logs in as.
    fn own_terms(address: &str) -> &str {
        address
    }

    /// The empty target: the server the address names, each Message a file
    /// there named as it says (ADR-0024, amendment 2026-12-02).
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The user comes from the address; the password or the key is the
    /// secret the Location names, never a setting.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address);
        if let Some(user) = Target::under(Self::SCHEMES, address).and_then(|named| named.user()) {
            transport = transport.logging_in_as(user);
        }
        transport.naming = Naming::read(settings);
        Ok(transport)
    }

    /// Claims made in the name of `node`, its node and that start of it,
    /// from here on; what the node's earlier starts still hold on the
    /// server is returned by the first receive that reaches it, and what
    /// this start holds through another Location is left (ADR-0024,
    /// amendments 2026-10-13 and 2026-11-22).
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.claiming = Claiming::recovering(Claimant::of(node));
        Ok(self)
    }

    /// The node's pins: each server's host key is held to the one it
    /// presented first.
    fn pinned_by(mut self, pins: &Arc<Pinned>) -> Self {
        self.pins = Arc::clone(pins);
        self
    }

    /// The key or the password the identity it is handed holds, presented
    /// at each connection.
    fn presenting(mut self, presenting: Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }
}

#[cfg(feature = "default")]
impl Transport for SftpTransport {
    fn name(&self) -> &'static str {
        "sftp"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a receive lists again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a receive lists the directory and returns")
    }

    /// Every file in the directory that is finished, not refused as it
    /// lies, and won — listed and claimed on the connection kept for the
    /// server, keys exchanged and authenticated on the first receive — and
    /// handed back unread: each body is read a request at a time as the
    /// runtime asks, `Accepted` removes the claimed file, `Refused` renames
    /// it back and it is not listed again while its length and modification
    /// time stay as they were, `Failed` renames it back for the next
    /// receive ([`connection`]). A scheduled pickup, so the arrival carries
    /// no peer: the key in play was Xmip's own.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        let (authority, directory) = (self.authority(), self.directory());
        let origin = |name: &str| {
            let [directory, slash, name] = pieces(directory, name);
            format!("sftp://{authority}/{directory}{slash}{name}")
        };
        self.clients.exchange(
            authority,
            || self.connect(authority).map(Connection::new),
            |connection| connection.harvest((directory, origin), &self.claiming, most),
        )
    }

    /// The files a listing left where they lie ([`Claiming::turned_away`]).
    fn turned_away(&self) -> transport::Turned {
        self.claiming.turned_away()
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed(
            "each WRITE request carries the next piece of the body as it is read",
        )
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Streamed("each READ asks for the next piece of the file")
    }

    /// Put the file in place on the connection kept for the server, keys
    /// exchanged and authenticated on the first send to it; a channel per
    /// file. It is named as the file family names it ([`Naming::placed`]):
    /// the name the Message was received under, else the Location's `name`
    /// pattern or its identifier; the target's own name where a test or a
    /// tool sent bytes it holds, and the folder a target names kept, as a
    /// path from where the send lands — the Location's directory on its own
    /// server — or there. It is written beside its target and renamed over
    /// it once whole and kept ([`Client::place`]).
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let (address, path) = self.resolve(target);
        let name = &self.naming.placed(&outgoing, path, "", address)?;
        let directory = if address == self.authority() {
            self.directory()
        } else {
            ""
        };
        let claimant = self.claiming.claimant();
        self.clients.exchange(
            address,
            || self.connect(address).map(Connection::new),
            |connection| {
                connection.with(|client| client.place(directory, claimant, name, &outgoing))
            },
        )
    }

    fn holds_back(&self) -> Option<&'static str> {
        Some("the file is written beside its target and renamed into place once kept")
    }

    /// The file family's claim, in SFTP's words (ADR-0024, amendment
    /// 2026-10-13).
    fn claims(&self) -> Option<&dyn ResourceClaim> {
        Some(self)
    }
}

#[cfg(feature = "default")]
impl Sited for SftpTransport {
    type Stamp = Stamp;

    fn claiming(&self) -> &Claiming<Stamp> {
        &self.claiming
    }

    /// On a channel of its own over the connection kept for the server, in
    /// the Location's directory.
    fn with_site<T>(&self, act: &mut dyn FnMut(Site<'_, Stamp>) -> Result<T>) -> Result<T> {
        let (authority, directory) = (self.authority(), self.directory());
        self.clients.exchange(
            authority,
            || self.connect(authority).map(Connection::new),
            |connection| {
                connection.with(|client| {
                    client.with_subsystem(directory, |sftp| act(&SftpSite::new(sftp)))
                })
            },
        )
    }
}

#[cfg(test)]
mod tests {
    mod openssh;

    use super::*;
    use ed25519_dalek::SigningKey;
    use std::assert_matches;
    use transport::loopback::Loopback;
    use transport::socket;
    use xcore::lock::Locked;
    use xcore::settings::Applies;

    /// What two listings take: a file is taken by the listing after the
    /// one that found it unchanged.
    fn settled(near: &SftpTransport) -> Vec<Arrived> {
        let first = near.receive().expect("listed");
        if !first.is_empty() {
            return first;
        }
        near.receive().expect("listed again")
    }

    #[test]
    fn sftp_declares_its_settings_and_reads_through_them() {
        use xcore::settings::given;
        SftpTransport::SETTINGS.assert_sound();
        let settings = [given("timeout", "2s")];
        let built = SftpTransport::open("sftp://courier@host:22/in", Applies::Receive, &settings)
            .expect("configured");
        assert_eq!(built.authority(), "host:22");
        assert_eq!(built.user, "courier");
        assert_eq!(built.timeout, Some(Duration::from_secs(2)));
        let password = [given("password", "x")];
        let Err(refused) = SftpTransport::open("host:22", Applies::Send, &password) else {
            panic!("a password is a credential, not a setting");
        };
        assert!(refused.message.contains("\"password\""), "{refused}");
        let user = [given("user", "courier")];
        assert!(
            SftpTransport::open("host:22", Applies::Send, &user).is_err(),
            "the user is the address's"
        );
    }

    #[test]
    fn the_transport_names_itself_and_claims_its_files() {
        let transport = SftpTransport::new("sftp://host:22/in");
        assert_eq!(transport.name(), "sftp");
        assert_eq!(transport.directions(), Directions::BOTH);
        assert!(transport.claims().is_some());
        assert_eq!(transport.authority(), "host:22");
        assert_eq!(
            transport.resolve("sftp://other:22/a/b.edi"),
            ("other:22", "a/b.edi"),
            "the folder kept"
        );
        assert_eq!(transport.resolve("plain.edi"), ("host:22", "plain.edi"));
        assert_eq!(transport.resolve(""), ("host:22", ""), "the Location's own");
    }

    /// Two Messages sent to one Location are put as two files under their
    /// own names, one carrying none under the Location's pattern, and a
    /// folder a target names is kept, bare or under the scheme; held bytes
    /// sent to the Location's own target name nothing, and are refused
    /// before the server is reached (ADR-0024, amendment 2026-12-02).
    #[test]
    fn each_message_is_put_under_its_own_name_and_a_folder_named_is_kept() {
        use transport::file_name::received_as;
        use xcore::settings::given;
        const PUTS: usize = 5;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let far_end = std::thread::spawn(move || {
            let host = SigningKey::from_bytes(&[0x5e; 32]);
            let (stream, _) =
                socket::accept_tcp(&listener, Some(Duration::from_secs(5))).expect("accept");
            let files = subsystem::Files::new();
            server::serve_channels(stream, &host, files, (PUTS, &fixture::check())).expect("served")
        });
        let given = [given("name", "order-{message}.edi")];
        let location = format!("sftp://{}@{address}", fixture::USER);
        let near = SftpTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .with_password(fixture::SECRET.as_str())
            .timing_out_after(Duration::from_secs(5));
        let own = SftpTransport::own_target(&location);
        let refused = near.send(own, b"held").expect_err("names nothing");
        assert!(refused.message.contains("names no file"), "{refused}");
        let message = "0199f0a1-7c2e";
        for name in [Some("1.edi"), Some("2.edi"), None] {
            let context = received_as(name);
            let body = name.unwrap_or("patterned").as_bytes();
            let outgoing = transport::Outgoing::held(body).carrying(&context);
            near.send_from(own, outgoing.of_message(message))
                .expect("put");
        }
        near.send("out/3.edi", b"3.edi").expect("a folder kept");
        near.send(&format!("sftp://{address}/out/4.edi"), b"4.edi")
            .expect("a folder kept under the scheme");
        drop(near);
        let served = far_end.join().expect("far end");
        let patterned = format!("order-{message}.edi");
        let expected = [
            ("1.edi", "1.edi"),
            ("2.edi", "2.edi"),
            (patterned.as_str(), "patterned"),
            ("out/3.edi", "3.edi"),
            ("out/4.edi", "4.edi"),
        ];
        for (name, bytes) in expected {
            let put = served.files.get(name).map(Vec::as_slice);
            assert_eq!(put, Some(bytes.as_bytes()), "{name}");
        }
        assert_eq!(served.files.len(), 5, "none written over another");
    }

    /// Open problem 262, 2026-12-05: a Location read its address's
    /// authority alone, so it took from and sent to where the login lands.
    /// Both follow the directory the address names, and so does the origin.
    #[test]
    fn a_location_receives_from_and_sends_to_the_directory_its_address_names() {
        use std::sync::{Arc, Mutex};
        let lying = [
            ("in/a.edi", "a"),
            ("a.edi", "home"),
            ("in/old/a.edi", "old"),
        ];
        let files = lying
            .into_iter()
            .map(|(name, bytes)| (name.to_string(), bytes.as_bytes().to_vec()))
            .collect();
        let shared: directory::Shared = Arc::new(Mutex::new(directory::Directory::new(files)));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let host = SigningKey::from_bytes(&[0x5e; 32]);
        let timing = (Some(Duration::from_secs(5)), fixture::check());
        let far = serving(listener, host, Arc::clone(&shared), timing).expect("serving");
        let near =
            fixture::near(format!("sftp://{address}/in/")).timing_out_after(Duration::from_secs(5));

        let arrived = settled(&near);
        let Ok([only]) = <[Arrived; 1]>::try_from(arrived) else {
            panic!("the directory's own file alone");
        };
        assert_eq!(only.origin_uri, format!("sftp://{address}/in/a.edi"));
        assert_eq!(only.taken().expect("taken").bytes, b"a");
        near.send("b.edi", b"b").expect("sent");
        near.send(&format!("sftp://{address}/c.edi"), b"c")
            .expect("sent to its own server by address");

        let names: Vec<String> = shared.locked().files.keys().cloned().collect();
        assert_eq!(names, ["a.edi", "in/b.edi", "in/c.edi", "in/old/a.edi"]);
        far.stop().expect("stopped");
    }

    #[test]
    fn a_hundred_puts_exchange_keys_once_and_a_connection_the_server_closed_is_replaced() {
        // A hundred: each put is a channel of its own, which is SFTP's.
        const SENDS: usize = 100;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let far_end = std::thread::spawn(move || {
            let host = SigningKey::from_bytes(&[0x5e; 32]);
            let mut served = Vec::new();
            for most in [SENDS, usize::MAX] {
                let (stream, _) =
                    socket::accept_tcp(&listener, Some(Duration::from_secs(5))).expect("accept");
                let files = subsystem::Files::new();
                served.push(
                    server::serve_channels(stream, &host, files, (most, &fixture::check()))
                        .expect("served"),
                );
            }
            served
        });
        let near = fixture::near(address).timing_out_after(Duration::from_secs(5));
        for n in 0..SENDS {
            near.send(&format!("{n}.edi"), n.to_string().as_bytes())
                .expect("put");
        }
        near.send("last.edi", b"after the close")
            .expect("put again");
        assert_eq!(near.clients.opened(), 2);
        drop(near);
        let served = far_end.join().expect("far end");
        let [first, second] = served.as_slice() else {
            panic!("two connections served: {served:?}");
        };
        // One key exchange and one authentication for every put.
        assert_eq!(first.files.len(), SENDS);
        assert_eq!(
            second.files.get("last.edi").expect("kept"),
            b"after the close"
        );
    }

    #[test]
    fn a_hundred_receives_exchange_keys_once_and_a_connection_the_server_closed_is_replaced() {
        // A hundred: each harvest is a channel of its own, which is SFTP's.
        const RECEIVES: usize = 100;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let far_end = std::thread::spawn(move || {
            let host = SigningKey::from_bytes(&[0x5e; 32]);
            for most in [RECEIVES, usize::MAX] {
                let (stream, _) =
                    socket::accept_tcp(&listener, Some(Duration::from_secs(5))).expect("accept");
                let mut files = subsystem::Files::new();
                files.insert("1.edi".to_string(), b"harvested".to_vec());
                server::serve_channels(stream, &host, files, (most, &fixture::check()))
                    .expect("served");
            }
        });
        let near = fixture::near(address).timing_out_after(Duration::from_secs(5));
        let mut arrived = Vec::new();
        for _ in 0..RECEIVES {
            for one in near.receive().expect("harvested") {
                arrived.push(one.taken().expect("taken"));
            }
        }
        // One key exchange for every harvest: the file taken once.
        let [harvested] = arrived.as_slice() else {
            panic!("taken once: {arrived:?}");
        };
        assert_eq!(harvested.bytes, b"harvested");
        assert_eq!(settled(&near).len(), 1, "harvested again");
        assert_eq!(near.clients.opened(), 2);
        drop(near);
        far_end.join().expect("far end");
    }

    #[test]
    fn a_failed_file_stays_a_refused_one_stays_unlisted_and_an_accepted_one_is_removed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let far_end = std::thread::spawn(move || {
            let host = SigningKey::from_bytes(&[0x5e; 32]);
            let (stream, _) =
                socket::accept_tcp(&listener, Some(Duration::from_secs(5))).expect("accept");
            let mut files = subsystem::Files::new();
            files.insert("a.edi".to_string(), b"first".to_vec());
            files.insert("b.edi".to_string(), transport::payload::patterned(100_000));
            server::serve(stream, &host, files, &fixture::check()).expect("served")
        });
        let near = fixture::near(address).timing_out_after(Duration::from_secs(5));
        let mut first = settled(&near);
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(Arrived::defers));
        // The first read through to its end and failed, the second refused
        // unread.
        let (_, mut body, acknowledgement) = first.remove(0).into_parts();
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
        assert_eq!(read, b"first");
        drop(body);
        acknowledgement
            .acknowledge(transport::Verdict::Failed)
            .expect("failed");
        first
            .remove(0)
            .refused(transport::Refusal::Unacceptable)
            .expect("refused");

        let Ok([again]) = <[Arrived; 1]>::try_from(settled(&near)) else {
            panic!("the failed file, not the refused one");
        };
        assert!(again.origin_uri.ends_with("/a.edi"));
        assert_eq!(again.taken().expect("taken").bytes, b"first");
        assert!(near.receive().expect("listed once more").is_empty());

        // Written again, the refused file is a new arrival.
        near.send("b.edi", b"written again").expect("put");
        let rewritten = settled(&near);
        assert_eq!(rewritten.len(), 1);
        let rewritten = rewritten.into_iter().next().expect("one");
        assert!(rewritten.origin_uri.ends_with("/b.edi"));
        rewritten
            .refused(transport::Refusal::Unacceptable)
            .expect("refused again");
        assert!(near.receive().expect("listed at last").is_empty());
        assert_eq!(near.clients.opened(), 1, "one connection for every receive");
        drop(near);
        let served = far_end.join().expect("far end");
        assert_eq!(served.files.len(), 1, "the accepted file is removed");
        assert_eq!(
            served
                .files
                .get("b.edi")
                .expect("the refused file lies there"),
            b"written again"
        );
    }

    #[test]
    fn each_user_has_a_directory_and_a_file_keeps_its_name_both_ways() {
        use context::property::{FILE_MODIFIED, FILE_NAME};
        use std::sync::Arc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = format!("sftp://{}", listener.local_addr().expect("address"));
        let dropped: directory::Shared = Arc::default();
        let out: directory::Shared = Arc::default();
        dropped
            .locked()
            .files
            .insert("edi-x12-1".into(), b"ISA".to_vec());
        let (to_drop, to_out) = (Arc::clone(&dropped), Arc::clone(&out));
        let host = SigningKey::from_bytes(&[0x5e; 32]);
        let chosen = move |user: &str| Arc::clone(if user == "drop" { &to_drop } else { &to_out });
        let secret = fixture::SECRET.as_str();
        let (drop_user, out_user) = (
            net::login::only("drop", secret),
            net::login::only("out", secret),
        );
        let check: net::login::Check =
            Arc::new(move |offered| drop_user(offered) || out_user(offered));
        let timeout = Some(Duration::from_secs(5));
        let far = serving_each(listener, host, chosen, (timeout, check)).expect("serving");

        let guessing = SftpTransport::new(address.clone())
            .logging_in_as("drop")
            .with_password("guessed")
            .timing_out_after(Duration::from_secs(5));
        let refused = guessing
            .receive()
            .expect_err("a password the check refuses");
        assert!(refused.message.contains("turned"), "{refused}");
        let nothing = SftpTransport::new(address.clone()).timing_out_after(Duration::from_secs(5));
        assert_matches!(nothing.receive(), Err(_), "a near end presenting nothing");

        let receive = SftpTransport::new(address.clone())
            .logging_in_as("drop")
            .with_password(secret)
            .timing_out_after(Duration::from_secs(5));
        let mut arrived = settled(&receive);
        assert_eq!(arrived.len(), 1);
        let taken = arrived.remove(0).taken().expect("taken");
        assert_eq!(taken.observation(FILE_NAME), Some("edi-x12-1"));
        let written = taken
            .observation(FILE_MODIFIED)
            .expect("when it was written");
        assert!(
            written.ends_with(".000000000Z"),
            "{written}: whole seconds, UTC"
        );

        let named = context::Context::new()
            .with_value(FILE_NAME, xcore::ScalarValue::Text("edi-x12-1".into()));
        let send = SftpTransport::new(address.clone())
            .logging_in_as("out")
            .with_password(secret)
            .timing_out_after(Duration::from_secs(5));
        send.send_from(&address, transport::Outgoing::held(b"ISA").carrying(&named))
            .expect("put under its name");
        assert_eq!(
            out.locked().files.get("edi-x12-1").map(Vec::as_slice),
            Some(&b"ISA"[..])
        );
        assert!(
            dropped.locked().files.is_empty(),
            "taken from the drop user's directory alone"
        );
        far.stop().expect("stopped");
    }

    #[test]
    fn the_loopback_puts_a_file_and_takes_it_with_the_peer_on_the_arrival() {
        let pair = SftpTransport::loopback();
        let arrived = pair.round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(
            arrived.origin_uri.starts_with("sftp://127.0.0.1:"),
            "{}",
            arrived.origin_uri
        );
        assert!(
            arrived.origin_uri.contains("/probe.bin?"),
            "{}",
            arrived.origin_uri
        );
        assert!(
            arrived.origin_uri.contains("ssh.user=xmip"),
            "{}",
            arrived.origin_uri
        );
        // A password login: the key a public key login promotes is proven
        // where a key is presented (`loopback.rs`).
        assert!(
            !arrived.origin_uri.contains("ssh.key="),
            "{}",
            arrived.origin_uri
        );
    }

    /// The loopback's password is drawn for each pair, never written down.
    #[test]
    fn the_loopbacks_password_is_drawn_for_each_pair() {
        let (one, other) = (SftpTransport::loopback(), SftpTransport::loopback());

        assert_matches!(one.password, Some(_));
        assert_ne!(one.password, other.password);
    }

    #[test]
    fn a_server_is_held_to_the_host_key_it_presented_first_and_refused_another() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let far_end = std::thread::spawn(move || {
            let host = SigningKey::from_bytes(&[0x5e; 32]);
            for _ in 0..2 {
                let (stream, _) =
                    socket::accept_tcp(&listener, Some(Duration::from_secs(5))).expect("accept");
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the second client hangs up at the host key it was not pinned to, \
                              which ends its session in an error by design"
                )]
                let _ = server::serve_channels(
                    stream,
                    &host,
                    subsystem::Files::new(),
                    (1, &fixture::check()),
                );
            }
        });
        let pins = Arc::new(Pinned::in_memory());
        let near = fixture::near(address.clone())
            .timing_out_after(Duration::from_secs(5))
            .pinned_by(&pins);
        near.send("first.edi", b"pinned")
            .expect("pinned on first contact");

        let elsewhere = Arc::new(Pinned::in_memory());
        elsewhere
            .hold(&format!("sftp://{address}"), "SHA256:another")
            .expect("pinned before");
        let held = fixture::near(address)
            .timing_out_after(Duration::from_secs(5))
            .pinned_by(&elsewhere);
        let refused = held
            .send("second.edi", b"refused")
            .expect_err("not its key");
        assert!(!refused.retryable, "{refused}");
        assert!(refused.message.contains("SHA256:another"), "{refused}");
        far_end.join().expect("served");
    }
}
