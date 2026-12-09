//! SFTP against a real `OpenSSH` server, where one is named: a file over the
//! 64 MiB a channel once granted, sent there and harvested back, and every
//! other file lying in its directory harvested, hashed and left.
//!
//! Until 2026-12-06 Xmip's SSH had met no SSH but its own: it sent with the
//! other direction's keys, never granted a window again and took a message
//! any peer may send for the one it waited for, so no third party's server
//! was reached and a file over 64 MiB stalled even at its own
//! (`xmip-core-library-ssh`).
//!
//! It runs only where `XMIP_SFTP_OPENSSH` names the server as a Location's
//! address, `sftp://<user>@<host>:<port>/<directory>`, and
//! `XMIP_SFTP_OPENSSH_KEY` the file of the `OpenSSH` private key,
//! unencrypted, the user signs in with, presented by the stand-in for
//! ssh-key's presenter; it says SKIPPED otherwise. Nothing in the estate
//! names a server or a key: whoever runs it does.

use std::io::Read;
use std::time::{Duration, Instant};

use codec::digest::Sha256;
use transport::{Arrived, Configured as _, Transport as _, Verdict};
use xcore::settings::Applies;

use crate::SftpTransport;

/// The variable naming the server.
const SERVER: &str = "XMIP_SFTP_OPENSSH";
/// The variable naming the key file.
const KEY: &str = "XMIP_SFTP_OPENSSH_KEY";
/// The secret the key is kept under for the test.
const SECRET: &str = "openssh.sftp";

/// What a read of the server waits at most, never Xmip's own pace.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long `body` is and its SHA-256, read a piece at a time.
fn digested(body: &mut dyn Read) -> (usize, String) {
    let (mut hash, mut length) = (Sha256::new(), 0);
    let mut piece = vec![0u8; 1 << 16];
    loop {
        let read = body.read(&mut piece).expect("read");
        let read = piece
            .get(..read)
            .expect("no more read than the piece holds");
        if read.is_empty() {
            return (length, codec::hex::encode(&hash.finish()));
        }
        hash.update(read);
        length = length
            .checked_add(read.len())
            .expect("a length usize holds");
    }
}

/// What a receive takes once a listing has found the files unchanged.
fn harvested(near: &SftpTransport) -> Vec<Arrived> {
    for _ in 0..3 {
        let arrived = near.receive().expect("listed");
        if !arrived.is_empty() {
            return arrived;
        }
    }
    Vec::new()
}

#[test]
fn a_file_over_64_mib_crosses_to_openssh_and_back() {
    let (Ok(address), Ok(key)) = (std::env::var(SERVER), std::env::var(KEY)) else {
        eprintln!("SKIPPED: {SERVER} and {KEY} name no OpenSSH server");
        return;
    };
    let kept = std::sync::Arc::new(transport::secured::Kept::default());
    let pem = std::fs::read_to_string(&key).expect("the key's file");
    kept.set(SECRET, xcore::SecretKind::Key, &pem);
    let near = SftpTransport::open(&address, Applies::Receive, &[])
        .expect("the address")
        .timing_out_after(PATIENCE)
        .presenting(crate::fixture::own(kept.secured(SECRET)))
        .expect("the key");

    let size = net::MAX_BODY + (1 << 20) + 7;
    let sent = transport::payload::patterned(size);
    let expected = codec::hex::encode(&codec::digest::sha256(&sent));
    let name = format!(
        "xmip-{}.bin",
        codec::hex::encode(&codec::random::array::<4>())
    );
    let began = Instant::now();
    near.send(&name, &sent).expect("sent");
    eprintln!(
        "sent {name}: {size} bytes, SHA-256 {expected}, in {:?}",
        began.elapsed()
    );

    let began = Instant::now();
    let mut found = None;
    for arrived in harvested(&near) {
        let (origin, mut body, acknowledgement) = arrived.into_parts();
        let (length, digest) = digested(&mut body);
        drop(body);
        let ours = origin.ends_with(&format!("/{name}"));
        eprintln!("harvested {origin}: {length} bytes, SHA-256 {digest}");
        // Ours is taken, so removed; any other is left as it lay.
        let verdict = if ours {
            Verdict::Accepted
        } else {
            Verdict::Failed
        };
        acknowledgement.acknowledge(verdict).expect("told");
        if ours {
            found = Some((length, digest));
        }
    }
    eprintln!("harvested in {:?}", began.elapsed());
    assert_eq!(
        found,
        Some((size, expected)),
        "the file sent, harvested back whole"
    );
    let again = near.receive().expect("listed again");
    assert!(
        again.iter().all(|one| !one.origin_uri.ends_with(&name)),
        "the file taken is removed"
    );
}
