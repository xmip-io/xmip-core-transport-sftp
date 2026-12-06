# xmip-core-transport-sftp

SFTP transport: the SSH file transfer protocol over an SSH session; a Receive Location lists and reads, a Send Location writes. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

One file is one Stream, carried over a real SSH handshake — Curve25519 key
exchange, an Ed25519 host key, `aes256-ctr` with `hmac-sha2-256`, then password
or public-key authentication and the `sftp` subsystem over one channel. The
transport brings its own far end (ADR-0051): an in-process SSH server serves a
directory held in memory, so one exchange runs both ways on this machine, and
a public-key login is promoted onto the arrival as `ssh.key`, `ssh.user`,
`ssh.signature` and `ssh.session` for the identity gate, names declared once
in `xmip-core-context` (`context::property`) for this transport and the gates.

## Who logs in

The far end links no authenticator — identity presentation is not a transport's (`architecture.toml`) — and is handed the check a login is asked of (`net::login::Check`): `serve`, `serve_channels`, `serve_directory`, `serving` and `serving_each` each take one. A password is admitted only where the check admits the user and the password offered; a key only where its signature verifies and then the check admits the user and the key (`net::login::OfferedKey`); a client is let go after six requests (`ssh::userauth`). The loopback checks the one password its near end was built with, drawn for each pair (`net::login::only`); a test's far end holding a key checks `net::login::only_key`; the System Tests' far ends ask `authenticate/password` (`PasswordAuthenticator::admits`) and `authenticate/ssh-key` (`Verifier::admits`). The client presents the password it was built with or the identity its Location is handed (`Configured::FRAMES`: `Ssh`, then `Login`; ADR-0019 clause 3, amendment 2026-12-04), and nothing otherwise — SSH's `none` method, which Xmip's server refuses. Until 2026-11-01 the far end admitted any password, and any key whose signature verified, so it chose a directory by the user a key merely named; and a client given nothing logged in as `xmip` with the password `xmip` (open problem 59; ADR-0019, amendment 2026-11-01).

## What the client presents

Outward, sftp presents through the mechanisms' presenters, each in its own module and handed in by the build (ADR-0019 clause 3 and ADR-0068, amendments 2026-12-04; the owner, 2026-12-04: *Each authentication should be in its module aka repo*): a key by `authenticate/ssh-key`'s `SshKeyPresenter`, in SSH public key user authentication, a password by `authenticate/password`'s, in a login. The build that links sftp links both (`transport-sftp` in the root `Cargo.toml`). A key's presentation is two steps, which the client frames (`ssh::userauth::public_key`, handed a `ssh::userauth::Signer`): the presenter offers its signature algorithm and public key, the client lays out RFC 4252 section 7's signed data for them over the session identifier, and the presenter signs it — `ssh-ed25519`, `ecdsa-sha2-nistp256` or `rsa-sha2-256`, whichever key the secret holds — having checked it is that signed data, for its key and its user. The request goes signed at once; the unsigned query section 7 allows first is never sent. The transport never holds the key. The Location's own secret goes out in either form (`Configured::OWN`), its kind choosing as each connection is made (`transport::Presented::exchange_held`): a `key` signs in, a `password` logs in, for the address's user; a `certificate` is refused in words. An identity handed in neither frame is refused, never passed over. The channel a presenter is handed is protected: SSH encrypts the line, and the server's host key is held to its pin before anything is presented.

Until 2026-12-04 the transport read an Ed25519 key from its secret and signed with it itself (`ssh::private_key::ed25519`), so no other key type could be presented, and the loopback signed in with a fixed key of its own; the loopback now logs in with a password drawn for each pair, and a key login is proven by this crate's tests through a stand-in for ssh-key's presenter, and by ssh-key's tests against its inward side.

SSH itself — the wire types, the binary packet protocol, the key exchange,
the cipher, user authentication and the session channel — is
`xmip-core-library-ssh`'s, which the ssh-key gate and identifier read keys,
signatures and fingerprints with too; what is this crate's is the SFTP
protocol over the channel, its client and its in-process far end. Until
2026-09-28 the SSH transport layer sat here, and verified an Ed25519
signature less strictly than the gate (ADR-0050, amendments 2026-09-25 and
2026-09-28).

Against a third party's server, `src/tests/openssh.rs` sends a file over
`net::MAX_BODY` to an OpenSSH server and harvests it back, with every other
file in the directory, where `XMIP_SFTP_OPENSSH` names the server as a
Location's address and `XMIP_SFTP_OPENSSH_KEY` the private key's file; it
says SKIPPED otherwise. Until 2026-12-06 this end's SSH had met no SSH but
its own, and reached no third party's server.

The far end serves channel after channel per connection, and `serving` serves every client a listener accepts at once over one shared directory (`transport::concurrent`): what several receiving nodes race at, as the System Tests' drop box does. It keeps what the claim leans on: an open with `EXCL` of an existing name, and a rename onto one, are refused, and a rename keeps the file's modification time. It offers OpenSSH's `posix-rename@openssh.com`, which replaces the name it renames onto, unless it is built to speak version 3 alone (`Directory::bare`), and lists the files directly in the folder a listing opens (`src/directory.rs`, `src/directory/rename.rs`).

A Send Location puts on an SSH connection whose keys are exchanged and whose user is authenticated once per server and kept (`transport::Pool`), a channel per file, each closed from both ends; the far end serves channel after channel until the client hangs up. Until 2026-09-27 every put exchanged keys and authenticated. A put sends the Message a `WRITE` request (32 KiB) at a time as it is read from the Ledger, never whole in memory (`Sending::Streamed`, 2026-10-19), and a receive claims no more files of a listing than the runtime has room for, the rest left for the next harvest.

A sent file is put in place whole or not at all, as the file family puts every one (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment 2026-12-05): written beside its target under `<name>.xmip-sending.<node location, percent-encoded>~<start>.<count>.<nanoseconds>`, opened with `SSH_FXF_EXCL`, which no receive takes, then renamed over the target once whole and kept in the Ledger (`Transport::holds_back`, `Outgoing::kept`), so a Party's poller never takes it half written (`src/placing.rs`). The rename is `posix-rename@openssh.com` where the server offers it, replacing the target at once; else `SSH_FXP_RENAME`, and where that is refused onto a target lying there, the target is removed and the rename made again, a moment with no file under its name. A send that fails removes what it wrote; one whose connection broke first leaves it under the mark, and a Receive Location of the node over that directory removes it as the node starts again (`Claimant::recover`). Until 2026-12-05 a send opened its target's name and wrote into it as the body was read (open problem 276).

A Receive Location harvests on the same kept connection, a channel per harvest. Until 2026-09-28 every receive exchanged keys and authenticated.

## Names, and a directory to a user

A file keeps its name both ways (ADR-0024, amendment 2026-10-20): an arrival carries the name it was dropped under as `file.name`, which the Message Context keeps, and a send names its file as the file family does — the name the Message was received under, else the Send Location's `name` pattern, `{message}` in it the Message's identifier, else the identifier alone, or the target's own name where a test or a tool sends bytes it holds — the one naming in the transport capability (`transport::file_name::Naming`), the `name` setting declared there once (`transport::file_name::PATTERN`). A Send Location names the empty target, its server (`Configured::own_target`, `transport::destination::OWN`); a folder a target names, `out/order.edi` or `sftp://host:22/out/order.edi`, is kept, a path from the Location's directory on its own server and from the directory the login lands in on another (`Naming::placed`), and must exist there. Until 2026-10-22 a send named its file by its target's last segment, so a Send Location whose address named the server alone wrote every file under one empty name; until 2026-12-02 a Send Location had no pattern, and a folder a target named was dropped, its file written where the login lands (ADR-0024, amendment 2026-12-02).

The far end serves one directory to everyone (`serving`) or one to each user (`serving_each`) — by a name the check admitted with its password or its key — and tells its owner of every file that arrives — closed after it was written under its own name, or renamed into place from a sent file's name — never of a name no listing takes (`Directory::telling`): the System Tests' receiving far ends, each on a virtual machine of its own, each Send Port a user of its own there (ADR-0028, amendments 2026-11-22 and 2026-11-25).

A Location works in the directory its address names, `in` of `sftp://user@host:22/in`, a path from where the login lands: a receive lists it and its arrivals' origins name it, `sftp://host:22/in/order.edi`; a send to its own server puts its file there, as FTP changes to its own (`CWD`). SFTP has no current directory, so the session joins each name it sends to it (`Sftp::at`). Until 2026-12-05 only the address's authority was read, and a Location took from and sent to the directory its login lands in (open problem 262).

## The claim

A file is taken once it is finished, and by one node (ADR-0024, amendment 2026-10-13): several receiving nodes may poll one directory, and whichever claims a file has it. The claim is the file family's, written once in the transport capability (`transport::claim`), in SFTP's words (`src/site.rs`): a file is taken by the listing after the one whose `READDIR` entry gave it the same length and modification time — the stability check, checked again by `SSH_FXP_STAT` once its turn is held; its turn is `<name>.xmip-claim`, opened with `SSH_FXF_CREAT` and `SSH_FXF_EXCL`, which the server refuses where it exists, holding the node's name and start; the claim is `SSH_FXP_RENAME` to `<name>.xmip-claim.<node location, percent-encoded>~<start>.<nanoseconds>`. A node built by the runtime (`Configured::on_node`) returns every claim its earlier starts still hold, and removes their turns, at its first receive that reaches the server, never what its own start holds through another Location (ADR-0024, amendment 2026-11-22). Until 2026-10-13 a receive claimed nothing, and two nodes on one directory could both take a file.

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive lists and claims over one channel and hands each claimed file back unread; its body is read a `READ` request (32 KiB) at a time as the runtime asks, never whole in memory. `Accepted` removes the claimed file (`SSH_FXP_REMOVE`). `Refused` renames it back under its dropped name: a refusal at a transport gate keeps nothing in Xmip, so the file is the only copy. This Location does not receive it again while it is unchanged — the length and modification time its `READDIR` entry carries (`SSH_FILEXFER_ATTR_SIZE` and `ACMODTIME`, whole seconds in version 3); written again, it is a new arrival. Version 3 times are whole seconds, so a file written again within the same second at the same length looks unchanged until it changes again. What is remembered as refused is the node process's: a node started again receives a refused file once more, and refuses it again. `Failed`, or an arrival let go without a verdict, renames it back, and a later receive lists it again. A return is a rename, which version 3 refuses onto an existing name, so a file dropped under the dropped name since is never replaced: the claimed one is held, with why (`SftpTransport::held`), and goes back once the name is free. The channel stays open, held by one thread for the receive, until every arrival of it has its verdict (`transport::together`), so the reads and removes cost the round trips they did when a receive took and removed every file itself; the connection then goes back to the pool. A send that finds it lent to a receive opens a connection of its own. Until 2026-10-02 a receive read and removed every file before handing it back.

A send target is read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), the one reading of a URI every technology calls: scheme, authority, path and decoded query. Until 2026-09-28 it was read through the transport capability's `socket::target`, which split it on its first slash and left the query in the path.

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which `Configured` reads (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, `timeout` and the capability's `name` (`transport::file_name::PATTERN`), and `SCHEMES`, `sftp`. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on — the tcp technology, SSH and the Ed25519 keys among them — are behind the default feature. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check an SFTP Location's settings though no node in their process loaded the technology. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

## The address alone

A Location is entered by its address (ADR-0064, amendment 2026-10-28): `sftp://user@host:22/dir`, the user it logs in as in the address's user part — no one where it names none — its password or key the secret the Location names (`secret = "<name>"`, set with `Set-XmipSecret`), never a setting. A send presents, before the Location's own secret, the identity ADR-0019 clause 3 (amendment 2026-12-03) hands it: a Party's key under `ssh-key`, else its `password`, each logging in as the user the identity's value names rather than the address's, each through its mechanism's presenter (amendment 2026-12-04). The `user` setting is deleted; `timeout` remains, and a Send Location's `name` pattern is taken since 2026-12-02.
