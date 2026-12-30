# xmip-core-transport-sftp

SFTP transport: the SSH File Transfer Protocol, version 3 (draft-ietf-secsh-filexfer-02), over Xmip's own Secure Shell (SSH). One file is one Stream: a Receive Location lists a directory on a server and takes each finished file, and a Send Location puts each Message there as a file, whole or not at all. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

SSH itself — the wire types, the binary packet protocol, the key exchange, the cipher, user authentication and the session channel — is [xmip-core-library-ssh](https://github.com/xmip-io/xmip-core-library-ssh)'s, which the ssh-key gate and identifier read keys, signatures and fingerprints with too. What is this crate's is the SFTP protocol over the channel, its client and its in-process far end.

## The address

A Location is entered by its address (ADR-0064, amendment 2026-10-28): `sftp://user@host:22/dir`. Its user part is the user it logs in as, no one where it names none; its password or key is the secret the Location names (`secret = "<name>"`), never a setting. Its path is the Location's directory, a path from where the login lands: a receive lists it and its arrivals' origins name it, `sftp://host:22/in/order.edi`, and a send to its own server puts its file there. SFTP has no current directory, so the session joins each name it sends to it (`Sftp::at`).

## Sending

A Send Location puts on an SSH connection kept per server (`transport::Pool`): keys exchanged and the user authenticated once, then a channel per file, each closed from both ends. A put sends the Message a `WRITE` request (32 KiB) at a time as it is read from the Ledger, never whole in memory (`Sending::Streamed`).

A sent file is put in place whole or not at all, as the file family puts every one (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment 2026-12-05; `src/placing.rs`). It is written beside its target under the mark `.xmip-sending.` and its node's name, opened with `SSH_FXF_EXCL`, which no receive takes, then renamed over the target once it is whole and kept in the Ledger (`Transport::holds_back`, `Outgoing::kept`), so a Party's poller never takes it half written. The rename is OpenSSH's `posix-rename@openssh.com` where the server offers it, replacing the target at once; else `SSH_FXP_RENAME`, and where that is refused onto a target lying there, the target is removed and the rename made again, a moment with no file under its name. A send that fails removes what it wrote; one whose connection broke first leaves it under the mark, and a Receive Location of the node over that directory removes it as the node starts again (`Claimant::recover`).

A send names its file as the file family does (`transport::file_name::Naming`; ADR-0024, amendments 2026-10-20 and 2026-12-02): the name the Message was received under, else the Send Location's `name` pattern, else the Message's identifier. A Send Location names the empty target, its server (`Configured::own_target`, `transport::destination::OWN`). A folder a target names, `out/order.edi` or `sftp://host:22/out/order.edi`, is kept, a path from the Location's directory on its own server and from where the login lands on another, and must exist there.

## Receiving, and the claim

A Receive Location harvests on the same kept connection, a channel per harvest, and claims no more files of a listing than the runtime has room for, the rest left for the next. An arrival carries the name the file was dropped under as `file.name`, which the Message Context keeps.

A file is taken once it is finished, and by one node (ADR-0024, amendment 2026-10-13): several receiving nodes may poll one directory, and whichever claims a file has it. The claim is the file family's (`transport::claim`), in SFTP's words (`src/site.rs`). A file is taken by the listing after the one whose `READDIR` entry gave it the same length and modification time, checked again by `SSH_FXP_STAT` once its turn is held. Its turn is `<name>.xmip-claim`, opened with `SSH_FXF_CREAT` and `SSH_FXF_EXCL`, which the server refuses where it exists; the claim is `SSH_FXP_RENAME` to the claimed name the capability gives. A node built by the runtime (`Configured::on_node`) returns every claim its earlier starts still hold, and removes their turns, at its first receive that reaches the server, never what its own start holds through another Location (ADR-0024, amendment 2026-11-22).

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive lists and claims over one channel and hands each claimed file back unread; its body is read a `READ` request (32 KiB) at a time as the runtime asks, never whole in memory.

- `Accepted` removes the claimed file (`SSH_FXP_REMOVE`).
- `Refused` renames it back under its dropped name: a refusal at a transport gate keeps nothing in Xmip, so the file is the only copy. This Location does not receive it again while its `READDIR` entry's length and modification time are unchanged. Version 3 times are whole seconds, so a file written again within the same second at the same length looks unchanged until it changes again. What is remembered as refused is the node process's: a node started again receives a refused file once more, and refuses it again.
- `Failed`, or an arrival let go without a verdict, renames it back, and a later receive lists it again.

A return is a rename, which version 3 refuses onto an existing name, so a file dropped under the dropped name since is never replaced: the claimed one is held, with why (`SftpTransport::held`), and goes back once the name is free. The channel stays open, held by one thread, until every arrival of it has its verdict (`transport::together`); the connection then goes back to the pool, and a send that finds it lent to a receive opens a connection of its own.

## The far end

The transport is its own far end (ADR-0051): an in-process SSH server serving the subsystem from a directory held in memory, a real handshake and not a general server. It serves channel after channel per connection, and `serving` serves every client a listener accepts at once over one shared directory (`transport::concurrent`), what several receiving nodes race at, as the System Tests' drop box does; `serving_each` serves one directory to each user, by the name the check admitted. It keeps what the claim leans on: an open with `EXCL` of an existing name, and a rename onto one, are refused, and a rename keeps the file's modification time. It offers `posix-rename@openssh.com` unless built to speak version 3 alone (`Directory::bare`), lists the files directly in the folder a listing opens (`src/directory.rs`, `src/directory/rename.rs`), and tells its owner of every file that arrives, closed under its own name or renamed into place from a sent file's name (`Directory::telling`).

It links no authenticator, since identity presentation is not a transport's (`architecture.toml`), and is handed the check a login is asked of (`net::login::Check`), which `serve`, `serve_channels`, `serve_directory`, `serving` and `serving_each` each take. A password is admitted only where the check admits the user and the password offered; a key only where its signature verifies and the check then admits the user and the key (`net::login::OfferedKey`); a client is let go after six requests (`ssh::userauth`). The loopback checks the one password its near end was built with, drawn for each pair (`net::login::only`); a test's far end holding a key checks `net::login::only_key`; the System Tests' far ends ask `identity/password` and `identity_ssh_key::authenticate`. Where a client authenticated by a public key, the far end promotes it onto the arrival for the identity gate: the key's fingerprint as `ssh.key`, the user as `ssh.user`, and the signature and the signed data it covers as `ssh.signature` and `ssh.session`, names declared once in `context::property`. A password login carries `ssh.user` alone.

Against a third party's server, `src/tests/openssh.rs` sends a file over `net::MAX_BODY` to an OpenSSH server and harvests it back, with every other file in the directory, where `XMIP_SFTP_OPENSSH` names the server as a Location's address and `XMIP_SFTP_OPENSSH_KEY` the private key's file; it says SKIPPED otherwise. Until 2026-12-06 this end's SSH had met no SSH but its own, and reached no third party's server.

## Security

- **The wire.** Xmip's SSH (`xmip-core-library-ssh`), both ways, since a receive polls as a client as a send does: `curve25519-sha256` key exchange, an Ed25519 host key, `aes256-ctr` with `hmac-sha2-256`. Either end aborts the exchange where the peer's ephemeral key is of small order, so the shared secret all zeros and known to anyone, telling the peer in a `DISCONNECT` (RFC 8731 section 3; until 2026-12-09 both ends took it, open problem 379). A server's host key is pinned on first contact (ADR-0019, amendment 2026-10-28): the first key `sftp://<host:port>` presents is kept, with no confirmation step, a node keeping its pins under its data directory, and a later different one is refused before anything is presented (`Client::connect`, `transport::Pinned`).
- **What it presents.** SSH user authentication (`Configured::FRAMES`: `Ssh`, then `Login`; ADR-0019 clause 3, amendment 2026-12-04), through the mechanisms' presenters, each in its own module and handed in by the build (ADR-0068; the owner, 2026-12-04: *Each authentication should be in its module aka repo*); the build that links sftp links both (`transport-sftp` in the root `Cargo.toml`).
  - A key, Ed25519, ECDSA P-256 (the Elliptic Curve Digital Signature Algorithm on the curve P-256) or RSA, by `identity_ssh_key::authenticate`'s presenter in public key user authentication. The presenter offers its algorithm and public key; the client lays out RFC 4252 section 7's signed data for them over the session identifier (`ssh::userauth::public_key`, handed a `ssh::userauth::Signer`); the presenter checks it is that data and signs it, `ssh-ed25519`, `ecdsa-sha2-nistp256` or `rsa-sha2-256`. The request goes signed at once, and the transport never holds the key.
  - A password, by `identity/password`'s presenter, in a login.

  A Party's identity goes out as the user its value names, its key before its password. The Location's own `secret` goes out in either form (`Configured::OWN`), its kind choosing as each connection is made (`transport::Presented::exchange_held`): a `key` signs in, a `password` logs in, for the address's user, and a `certificate` is refused in words. An identity in neither frame is refused, never passed over. With nothing to present the client offers SSH's `none` method, which Xmip's server refuses.
- **Not spoken yet** (open problem 278): the hybrid key exchange `mlkem768x25519-sha256`, which OpenSSH offers first since its release 10.0; a cipher beside `aes256-ctr`; a host key other than Ed25519, so a server holding only an RSA or ECDSA host key is not reached; and, on the far end, the unsigned key query RFC 4252 section 7 allows, which it answers with a failure (open problem 291).

## The declaration

`src/declaration.rs` declares `timeout`, the capability's `name` pattern (`transport::file_name::PATTERN`) and the scheme `sftp`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The user it logs in as is the address's, never a setting.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `timeout` | both | optional | the wait on a peer that stops mid-exchange |
| `name` | send | optional | a file's name where the Message carries none |

## Not built yet

- The far end holds each directory whole in memory, a file no larger than `net::MAX_BODY`.
- A file a send could not remove, its connection broken first, stays beside its target until a Receive Location of its node over that directory starts (open problem 293).
- A Send Location cannot write in a folder of its own and move the file in, for a Party whose poller takes every name it lists (open problem 294).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
