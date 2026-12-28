//! An SFTP packet as both ends write and read it, version 3
//! (draft-ietf-secsh-filexfer-02, sections 3 to 7): the packet types, the
//! open and attribute flags, the status codes, the frame, and the bodies
//! read off it — the vocabulary the client ([`crate::subsystem`]) shares
//! with the far end ([`crate::directory`]).

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use ssh::SshRead;
use transport::error::{Result, TransportError, protocol_error};

use crate::subsystem::{Listed, Stamp};

pub(crate) const INIT: u8 = 1;
pub(crate) const VERSION: u8 = 2;
pub(crate) const OPEN: u8 = 3;
pub(crate) const CLOSE: u8 = 4;
pub(crate) const READ: u8 = 5;
pub(crate) const WRITE: u8 = 6;
pub(crate) const OPENDIR: u8 = 11;
pub(crate) const READDIR: u8 = 12;
pub(crate) const REMOVE: u8 = 13;
pub(crate) const STAT: u8 = 17;
pub(crate) const RENAME: u8 = 18;
pub(crate) const EXTENDED: u8 = 200;
pub(crate) const STATUS: u8 = 101;
pub(crate) const HANDLE: u8 = 102;
pub(crate) const DATA: u8 = 103;
pub(crate) const NAME: u8 = 104;
pub(crate) const ATTRS: u8 = 105;

pub(crate) const F_READ: u32 = 0x0000_0001;
pub(crate) const F_WRITE: u32 = 0x0000_0002;
pub(crate) const F_CREAT: u32 = 0x0000_0008;
pub(crate) const F_TRUNC: u32 = 0x0000_0010;
pub(crate) const F_EXCL: u32 = 0x0000_0020;

pub(crate) const OK: u32 = 0;
pub(crate) const EOF: u32 = 1;
pub(crate) const NO_SUCH_FILE: u32 = 2;
pub(crate) const FAILURE: u32 = 4;
pub(crate) const OP_UNSUPPORTED: u32 = 8;

/// The attribute flags a listing's entries carry (section 5): the length,
/// the owner, the permissions, the access and modification times, and
/// extensions.
pub(crate) const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
pub(crate) const ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub(crate) const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;

/// The file type in an entry's permissions, and the one of a folder, as
/// POSIX writes them (`S_IFMT` and `S_IFDIR`).
const KIND: u32 = 0o170_000;
pub(crate) const FOLDER: u32 = 0o040_000;

/// A framed SFTP packet: the length, the type, the body. Both ends frame
/// the same way.
///
/// # Errors
/// Where the type and body are longer than the length prefix holds.
pub(crate) fn frame(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let length = body
        .len()
        .checked_add(1)
        .and_then(|length| u32::try_from(length).ok());
    let (Some(length), Some(framed)) = (length, body.len().checked_add(5)) else {
        return Err(protocol_error(
            "an SFTP packet longer than its length prefix holds",
        ));
    };
    let mut out = Vec::with_capacity(framed);
    out.u32_be(length).byte(kind).bytes(body);
    Ok(out)
}

/// A packet's type, and the body after it.
///
/// # Errors
/// Where the packet is empty.
pub(crate) fn typed(packet: &[u8]) -> Result<(u8, &[u8])> {
    let (kind, body) = packet
        .split_first()
        .ok_or_else(|| protocol_error("an SFTP packet with no type"))?;
    Ok((*kind, body))
}

/// The status code an SFTP STATUS body carries.
pub(crate) fn code(body: &[u8]) -> Result<u32> {
    let mut reader = Cursor::new(body);
    let _id = reader.u32_be()?;
    Ok(reader.u32_be()?)
}

/// The files a NAME body carries, each with its stamp. A folder, where the
/// entry's permissions say it is one, is none; a name that is not UTF-8,
/// which no request here can give back, goes to `passed_over` as far as it
/// reads.
///
/// # Errors
/// Where the body is cut short.
pub(crate) fn entries(body: &[u8], passed_over: &mut Vec<String>) -> Result<Vec<Listed>> {
    let mut reader = Cursor::new(body);
    let _id = reader.u32_be()?;
    let count = reader.u32_be()?;
    let mut names = Vec::new();
    for _ in 0..count {
        let name = reader.string()?;
        let _longname = reader.string()?;
        let (stamp, folder) = attributes(&mut reader)?;
        if folder {
            continue;
        }
        match str::from_utf8(name) {
            Ok(name) => names.push((name.to_owned(), stamp)),
            Err(_) => passed_over.push(String::from_utf8_lossy(name).into_owned()),
        }
    }
    Ok(names)
}

/// The stamp an entry's attributes give — its length and modification time
/// where both are there — and whether its permissions say it is a folder;
/// every other attribute read past.
///
/// # Errors
/// Where the attributes are cut short.
pub(crate) fn attributes(reader: &mut Cursor<'_>) -> Result<(Option<Stamp>, bool)> {
    let flags = reader.u32_be()?;
    let length = if flags & ATTR_SIZE == 0 {
        None
    } else {
        Some(reader.u64_be()?)
    };
    if flags & ATTR_UIDGID != 0 {
        let _owner = (reader.u32_be()?, reader.u32_be()?);
    }
    let folder = flags & ATTR_PERMISSIONS != 0 && reader.u32_be()? & KIND == FOLDER;
    let modified = if flags & ATTR_ACMODTIME == 0 {
        None
    } else {
        let _accessed = reader.u32_be()?;
        Some(reader.u32_be()?)
    };
    if flags & ATTR_EXTENDED != 0 {
        for _ in 0..reader.u32_be()? {
            let _pair = (reader.string()?, reader.string()?);
        }
    }
    let stamp = length
        .zip(modified)
        .map(|(length, modified)| Stamp { length, modified });
    Ok((stamp, folder))
}

/// The server's refusal of `what`, by the STATUS body it answered.
pub(crate) fn status_error(body: &[u8], what: &str) -> TransportError {
    refused(what, code(body).unwrap_or(FAILURE))
}

/// The server's refusal of `what`, with the SFTP status it answered.
pub(crate) fn refused(what: &str, status: u32) -> TransportError {
    protocol_error(format!(
        "the server refused {what} with SFTP status {status}"
    ))
}

/// The handle a HANDLE body carries.
///
/// # Errors
/// Where the body is cut short or the handle is not UTF-8.
pub(crate) fn handle_of(body: &[u8]) -> Result<String> {
    let mut reader = Cursor::new(body);
    let _id = reader.u32_be()?;
    utf8(reader.string()?)
}

/// An SFTP name or handle as text, kept; one only read is read where it
/// lies (`SshRead::text`).
///
/// # Errors
/// Where the bytes are not UTF-8.
pub(crate) fn utf8(bytes: &[u8]) -> Result<String> {
    str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| protocol_error(format!("an SFTP name or handle that is not UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use ssh::SshWrite;

    #[test]
    fn a_framed_packet_carries_its_type_and_body_length() {
        let framed = frame(OPEN, b"abcd").expect("framed");
        let (length, packet) = framed.split_first_chunk::<4>().expect("a length");
        assert_eq!(length, &5u32.to_be_bytes());
        assert_eq!(typed(packet).expect("typed"), (OPEN, &b"abcd"[..]));
        assert_matches!(typed(&[]), Err(_), "a packet with no type");
    }

    #[test]
    fn a_status_code_and_a_name_list_read_back_off_their_bodies() {
        let mut status = Vec::new();
        status.u32_be(7).u32_be(EOF).string(b"done").string(b"");
        assert_eq!(code(&status).expect("code"), EOF);
        let mut name = Vec::new();
        name.u32_be(1).u32_be(3);
        name.string(b"one").string(b"one").u32_be(0);
        name.string(b"two")
            .string(b"two")
            .u32_be(ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME)
            .u64_be(5)
            .u32_be(1)
            .u32_be(2)
            .u32_be(0o644)
            .u32_be(7)
            .u32_be(9);
        name.string(b"three")
            .string(b"three")
            .u32_be(ATTR_SIZE | ATTR_EXTENDED)
            .u64_be(1)
            .u32_be(1)
            .string(b"k")
            .string(b"v");
        let stamp = Stamp {
            length: 5,
            modified: 9,
        };
        assert_eq!(
            entries(&name, &mut Vec::new()).expect("names"),
            vec![
                ("one".to_string(), None),
                ("two".to_string(), Some(stamp)),
                ("three".to_string(), None),
            ]
        );
    }

    #[test]
    fn a_folder_is_no_file_and_a_name_that_is_no_text_is_passed_over() {
        let mut body = Vec::new();
        body.u32_be(1).u32_be(4);
        for (name, mode) in [
            (&b"old"[..], 0o040_755),
            (b"\xe9.edi", 0o100_644),
            (b"\xe9", 0o040_755),
            (b"a.edi", 0o100_644),
        ] {
            body.string(name).string(b"");
            body.u32_be(ATTR_PERMISSIONS).u32_be(mode);
        }
        let mut passed_over = Vec::new();
        let listed = entries(&body, &mut passed_over).expect("listed");
        assert_eq!(listed, [("a.edi".to_string(), None)]);
        assert_eq!(passed_over, ["\u{fffd}.edi"], "a file, never a folder");
    }

    #[test]
    fn a_name_that_is_not_utf8_is_refused() {
        assert_matches!(utf8(&[0xff, 0xfe]), Err(_));
        assert_eq!(utf8(b"probe.bin").expect("utf8"), "probe.bin");
    }
}
