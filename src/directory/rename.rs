//! The far end's renames: version 3's `RENAME`, which refuses a name that
//! exists (draft-ietf-secsh-filexfer-02, section 6.5), and OpenSSH's
//! `posix-rename@openssh.com`, which replaces it as `rename(2)` does,
//! offered unless the directory is bare ([`Directory::bare`]); any other
//! extended request is unsupported. Each keeps when the file was written.
//! A rename that puts a sent file in place — from a name no listing takes
//! onto one that may arrive (`crate::placing`) — is told as that file
//! arriving, as the close of one written under its own name is.

use codec::cursor::Cursor;
use ssh::SshRead;
use transport::claim::{is_unfinished, may_arrive};
use transport::error::Result;

use super::{Directory, status};
use crate::placing::POSIX_RENAME;
use crate::subsystem::{FAILURE, NO_SUCH_FILE, OK, OP_UNSUPPORTED, utf8};

/// `RENAME`: refused onto a name that exists, as version 3 says.
pub(super) fn on_rename(reader: &mut Cursor<'_>, directory: &mut Directory) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let (from, to) = (utf8(reader.string()?)?, utf8(reader.string()?)?);
    if directory.files.contains_key(&to) {
        return Ok(status(id, FAILURE, "the new name exists"));
    }
    Ok(moved(id, directory, &from, &to))
}

/// `EXTENDED`: OpenSSH's rename, replacing what lies under the new name,
/// where the directory offers it.
pub(super) fn on_extended(reader: &mut Cursor<'_>, directory: &mut Directory) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    if reader.string()? != POSIX_RENAME.as_bytes() || directory.bare {
        return Ok(status(id, OP_UNSUPPORTED, "an extension not offered"));
    }
    let (from, to) = (utf8(reader.string()?)?, utf8(reader.string()?)?);
    Ok(moved(id, directory, &from, &to))
}

/// `from` moved to `to`, over what lies there, with when it was written;
/// its owner told where it puts a sent file in place.
fn moved(id: u32, directory: &mut Directory, from: &str, to: &str) -> Vec<u8> {
    let Some(bytes) = directory.files.remove(from) else {
        return status(id, NO_SUCH_FILE, "no such file");
    };
    directory.files.insert(to.to_string(), bytes);
    match directory.written.remove(from) {
        Some(written) => directory.written.insert(to.to_string(), written),
        None => directory.written.remove(to),
    };
    if is_unfinished(from)
        && may_arrive(to)
        && let Some(told) = &directory.told
    {
        told(to);
    }
    status(id, OK, "renamed")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use xcore::lock::Locked;

    use codec::writer::ByteWriter;
    use ssh::SshWrite;

    use super::super::{Directory, Told, answer};
    use crate::placing::POSIX_RENAME;
    use crate::subsystem::{EXTENDED, FAILURE, OK, OP_UNSUPPORTED, RENAME, code};

    /// The status `directory` answers renaming `from` to `to`, by
    /// OpenSSH's rename where `replacing`, else by version 3's.
    fn renamed(directory: &mut Directory, from: &str, to: &str, replacing: bool) -> u32 {
        let mut body = Vec::new();
        body.u32_be(1);
        if replacing {
            body.string(POSIX_RENAME.as_bytes());
        }
        body.string(from.as_bytes()).string(to.as_bytes());
        let kind = if replacing { EXTENDED } else { RENAME };
        let reply = answer(kind, &body, directory, &mut BTreeMap::new(), &mut 0).expect("answered");
        code(&reply[5..]).expect("a status")
    }

    #[test]
    fn version_3_refuses_a_name_that_exists_and_posix_rename_replaces_it() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let hearing = Arc::clone(&heard);
        let told: Told = Arc::new(move |name: &str| hearing.locked().push(name.to_string()));
        let mut far = Directory::default().telling(told);
        let sent = "in/order.edi.xmip-sending.node~1.7.1790000000123456789";
        far.files
            .insert("in/order.edi".to_string(), b"old".to_vec());
        far.files.insert(sent.to_string(), b"new".to_vec());

        assert_eq!(renamed(&mut far, sent, "in/order.edi", false), FAILURE);
        assert_eq!(renamed(&mut far, sent, "in/order.edi", true), OK);

        assert_eq!(far.files.len(), 1);
        assert_eq!(far.files["in/order.edi"], b"new");
        assert_eq!(*heard.locked(), ["in/order.edi"], "told as it arrived");
        far.files.insert("in/a.edi".to_string(), b"a".to_vec());
        assert_eq!(renamed(&mut far, "in/a.edi", "in/b.edi", false), OK);
        assert_eq!(
            heard.locked().len(),
            1,
            "a rename of an arrival is no arrival"
        );
    }

    #[test]
    fn a_bare_directory_offers_no_extension_and_answers_one_unsupported() {
        let mut bare = Directory::default().bare();
        bare.files.insert("a.edi".to_string(), b"a".to_vec());
        assert_eq!(renamed(&mut bare, "a.edi", "b.edi", true), OP_UNSUPPORTED);
        assert!(bare.files.contains_key("a.edi"), "not renamed");
        let version = |directory: &mut Directory| {
            answer(1, &[0, 0, 0, 3], directory, &mut BTreeMap::new(), &mut 0).expect("a version")
        };
        assert_eq!(version(&mut bare).len(), 9, "the version alone");
        let offered = version(&mut Directory::default());
        assert!(
            offered
                .windows(POSIX_RENAME.len())
                .any(|at| at == POSIX_RENAME.as_bytes())
        );
    }
}
