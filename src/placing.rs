//! A sent file put in place over SFTP: written beside its target under a
//! name no receive takes, and renamed over it once whole and kept, as the
//! file family puts every sent file in place
//! (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
//! 2026-12-05). A reader at the far end, Xmip's receive or a Party's own
//! poller, finds the target as it was or whole, never in between. Until
//! 2026-12-05 a send opened its target's name and wrote into it as the body
//! was read, so a poller could take it half written and a send that failed
//! left a part under the real name (open problem 276).
//!
//! **The rename replaces the target at once where the server can.** Version
//! 3's `RENAME` refuses a name that exists (draft-ietf-secsh-filexfer-02,
//! section 6.5); OpenSSH's `posix-rename@openssh.com` replaces it as
//! `rename(2)` does, and is asked wherever the server offered it in its
//! `VERSION`. Elsewhere a rename refused onto a target that lies there
//! removes the target and renames again: a moment with no file under its
//! name, never a part of one.
//!
//! A send that fails removes what it wrote. Where the connection broke
//! first, the file stays under the mark no receive takes, and a Receive
//! Location of the node over that directory removes it as the node starts
//! again (`transport::claim::Claimant::recover`).

use codec::writer::ByteWriter;
use ssh::SshWrite;
use transport::Outgoing;
use transport::claim::{Claimant, Placing};
use transport::error::Result;

use crate::client::Client;
use crate::packet::{EXTENDED, NO_SUCH_FILE, OK, refused};
use crate::subsystem::Sftp;

/// OpenSSH's rename that replaces a file lying under the new name at once,
/// as `rename(2)` does, where version 3's `RENAME` refuses it: offered in
/// the server's `VERSION`, asked as an `EXTENDED` request
/// (draft-ietf-secsh-filexfer-02, sections 4 and 8; OpenSSH's `PROTOCOL`,
/// section 4.3).
pub(crate) const POSIX_RENAME: &str = "posix-rename@openssh.com";

impl Sftp<'_, '_> {
    /// `written` renamed over `target`, replacing what lies there: by
    /// [`POSIX_RENAME`] where the server offered it, else by `RENAME`, the
    /// target removed first where one lies there.
    ///
    /// # Errors
    /// Where the server refused the rename, or the removal of the target.
    pub fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        if self.posix_rename {
            let mut rename = Vec::new();
            rename
                .u32_be(self.id())
                .string(POSIX_RENAME.as_bytes())
                .string(self.at(written).as_bytes())
                .string(self.at(target).as_bytes());
            return self.request(EXTENDED, &rename, "the rename over the target");
        }
        let status = self.rename(written, target)?;
        if status == OK {
            return Ok(());
        }
        if self.stat(target)?.is_none() {
            return Err(refused("the rename", status));
        }
        match self.removed(target)? {
            OK | NO_SUCH_FILE => {}
            status => return Err(refused("the removal of the target", status)),
        }
        match self.rename(written, target)? {
            OK => Ok(()),
            status => Err(refused("the rename", status)),
        }
    }
}

/// A send's file at the far end: the session it is written over, and the
/// body it is written from.
struct Beside<'s, 'a, 'c, 'o, 'b> {
    sftp: &'s mut Sftp<'a, 'c>,
    outgoing: &'o Outgoing<'b>,
}

impl Placing for Beside<'_, '_, '_, '_, '_> {
    /// Opened new, never over a file lying there, and written a request's
    /// worth at a time as the body is read.
    fn write(&mut self, written: &str) -> Result<()> {
        self.sftp.put(written, self.outgoing)
    }

    fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        self.sftp.replace(written, target)
    }

    fn discard(&mut self, written: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a file the remove leaves stays under the mark no receive takes, and the \
                      node's Receive Location over the directory removes it as the node starts \
                      again"
        )]
        let _ = self.sftp.removed(written);
    }
}

impl Client {
    /// `outgoing`'s body put in place as `name` in `directory` — a path
    /// from where the login lands, empty for there — on a channel of its
    /// own: written beside it under the name `claimant` gives, and renamed
    /// over it once whole and kept ([`Outgoing::kept`]).
    ///
    /// # Errors
    /// Where the body could not be read, the Ledger did not keep it, or the
    /// server refused a step; the target is left as it was.
    pub fn place(
        &mut self,
        directory: &str,
        claimant: &Claimant,
        name: &str,
        outgoing: &Outgoing<'_>,
    ) -> Result<()> {
        self.with_subsystem(directory, |sftp| {
            claimant.place(name, &mut Beside { sftp, outgoing }, || outgoing.kept())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use xcore::lock::Locked;

    use ed25519_dalek::SigningKey;
    use transport::concurrent::Concurrent;
    use transport::{Configured as _, Outgoing, Transport};

    use crate::directory::{Directory, Shared, Told};

    /// A far end serving `directory`, telling `heard` the name of each file
    /// that arrives, and the address of a Location over its folder `in`.
    fn far(directory: Directory, heard: &Arc<Mutex<Vec<String>>>) -> (Concurrent, Shared, String) {
        let hearing = Arc::clone(heard);
        let told: Told = Arc::new(move |name: &str| hearing.locked().push(name.to_string()));
        let shared: Shared = Arc::new(Mutex::new(directory.telling(told)));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let address = listener.local_addr().expect("address").to_string();
        let host = SigningKey::from_bytes(&[0x5e; 32]);
        let timing = (Some(Duration::from_secs(10)), crate::fixture::check());
        let far = crate::serving(listener, host, Arc::clone(&shared), timing).expect("serving");
        (far, shared, format!("sftp://{address}/in"))
    }

    /// The names at the far end, and the bytes of `in/order.edi`.
    fn lying(shared: &Shared) -> (Vec<String>, Vec<u8>) {
        let held = shared.locked();
        let names = held.files.keys().cloned().collect();
        (
            names,
            held.files.get("in/order.edi").cloned().unwrap_or_default(),
        )
    }

    /// Open problem 276, 2026-12-05: a send wrote straight to its target
    /// name, so a reader could take it half written. It is written beside
    /// the target and renamed over it, over a server that offers OpenSSH's
    /// rename and over one that speaks version 3 alone, a file lying there
    /// replaced; the far end hears of each file by its name as it is
    /// renamed into place, never of the name it was written under.
    #[test]
    fn a_sent_file_is_renamed_into_place_whole_over_either_rename() {
        for directory in [Directory::default(), Directory::default().bare()] {
            let heard = Arc::new(Mutex::new(Vec::new()));
            let (serving, shared, location) = far(directory, &heard);
            let near = crate::fixture::near(location).timing_out_after(Duration::from_secs(10));
            assert_matches!(near.holds_back(), Some(_));
            near.send("order.edi", b"ISA old").expect("sent");
            near.send("order.edi", b"ISA new").expect("sent over it");
            let (names, bytes) = lying(&shared);
            assert_eq!(names, ["in/order.edi"]);
            assert_eq!(bytes, b"ISA new");
            assert_eq!(*heard.locked(), ["in/order.edi", "in/order.edi"]);
            serving.stop().expect("stopped");
        }
    }

    /// A send whose body ends short of its length leaves the target as it
    /// was, and nothing beside it.
    #[test]
    fn a_send_that_fails_leaves_the_target_and_nothing_beside_it() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let (serving, shared, location) = far(Directory::default(), &heard);
        let near = crate::fixture::near(location).timing_out_after(Duration::from_secs(10));
        near.send("order.edi", b"ISA").expect("sent");
        let short = Outgoing::new(100_000, || Ok(Box::new(&b"ISA*00*"[..])));
        near.send_from("order.edi", short).expect_err("short");
        let (names, bytes) = lying(&shared);
        assert_eq!(names, ["in/order.edi"], "the written file removed");
        assert_eq!(bytes, b"ISA");
        assert_eq!(heard.locked().len(), 1, "told of the first send alone");
        serving.stop().expect("stopped");
    }
}
