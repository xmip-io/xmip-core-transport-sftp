//! The SFTP subsystem, version 3 (draft-ietf-secsh-filexfer-02): the client's
//! requests — INIT, OPEN, WRITE, READ, CLOSE, OPENDIR, READDIR, REMOVE, the
//! claim's STAT and RENAME (`site.rs`), and a send's rename over its target
//! (`placing.rs`) — in the packets it shares with the far end in
//! [`crate::directory`] (`packet.rs`).
//! The client here is Xmip putting a file into a directory and reading files
//! out of one, a request's worth at a time.
//!
//! **A session works in its Location's directory**, `sftp://user@host/in`,
//! as FTP changes to its own (`CWD`): SFTP has no current directory, so each
//! name a request carries is joined to it ([`write_joined`]) and a listing
//! lists it. Until 2026-12-05 the address's directory was not read, and a
//! Location sent to and took from the login's own folder (open problem 262).
//!
//! **Each request is written once.** Its length's room, its type and its
//! body go into the one buffer the session keeps, the length is written in
//! last, and the packet leaves in one write: no body is built only to be
//! copied behind its frame.

use std::collections::BTreeMap;
use std::fmt;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use ssh::{SshRead, SshWrite};
use transport::error::{Result, protocol_error};

use ssh::channel::Channel;

use crate::packet::{
    CLOSE, DATA, EOF, F_CREAT, F_EXCL, F_READ, F_WRITE, HANDLE, INIT, NAME, OK, OPEN, OPENDIR,
    READ, READDIR, STATUS, VERSION, WRITE, code, entries, handle_of, status_error, typed,
};

/// The subsystem's name, which the channel asks for (RFC 4254 section 6.5).
pub const SUBSYSTEM: &str = "sftp";
/// The version this transport speaks.
pub const PROTOCOL: u32 = 3;
/// The most one read or write carries in a single request.
const CHUNK: usize = 32_768;

/// A directory of files, name to bytes, as the far end holds it.
pub type Files = BTreeMap<String, Vec<u8>>;

/// What says a listed file is unchanged: its length and its modification
/// time, in the seconds SFTP version 3 carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub length: u64,
    pub modified: u32,
}

/// A listed file's name, with its stamp where the server gave both its
/// length and its modification time.
pub type Listed = (String, Option<Stamp>);

/// The client's side of the subsystem over an open channel.
pub struct Sftp<'a, 'conn> {
    channel: &'a mut Channel<'conn>,
    next_id: u32,
    /// The directory every name is in, a path from where the login lands;
    /// empty where the Location's address names none.
    pub(crate) directory: &'a str,
    /// The names the last listing gave that are not UTF-8, as far as each
    /// reads ([`crate::packet::entries`]).
    pub(crate) passed_over: Vec<String>,
    /// Whether the server offered [`crate::placing::POSIX_RENAME`].
    pub(crate) posix_rename: bool,
    /// The request being written, kept between requests: its length's room,
    /// its type and its body ([`Self::framing`]).
    out: Vec<u8>,
}

/// The session's own state: its channel says nothing of itself.
impl fmt::Debug for Sftp<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sftp")
            .field("next_id", &self.next_id)
            .field("directory", &self.directory)
            .field("posix_rename", &self.posix_rename)
            .finish_non_exhaustive()
    }
}

impl<'a, 'conn> Sftp<'a, 'conn> {
    /// Exchange the INIT and VERSION that open the subsystem, working in
    /// `directory` from here on: every name a request carries is in it.
    ///
    /// # Errors
    /// Where the server answered another version.
    pub fn start(channel: &'a mut Channel<'conn>, directory: &'a str) -> Result<Self> {
        let mut sftp = Self {
            channel,
            next_id: 1,
            directory,
            passed_over: Vec::new(),
            posix_rename: false,
            out: Vec::new(),
        };
        sftp.framing(INIT).u32_be(PROTOCOL);
        sftp.send()?;
        let (kind, body) = sftp.recv()?;
        let mut version = Cursor::new(&body);
        if kind != VERSION || version.u32_be()? != PROTOCOL {
            return Err(protocol_error(
                "a server that does not speak SFTP version 3",
            ));
        }
        // The extensions it offers, each a name and its data.
        while !version.remaining().is_empty() {
            let (name, _) = (version.string()?, version.string()?);
            sftp.posix_rename |= name == crate::placing::POSIX_RENAME.as_bytes();
        }
        Ok(sftp)
    }

    /// Put `outgoing`'s body into the directory as `name`, a new file, a
    /// `WRITE` of [`CHUNK`] bytes at a time as it is read, never whole in
    /// memory; an empty body one empty `WRITE`. A send writes it beside its
    /// target and renames it over it (`crate::placing`).
    ///
    /// # Errors
    /// Where the body could not be read, or the open, a write or the close
    /// was refused: a file of that name exists already among them.
    pub fn put(&mut self, name: &str, outgoing: &transport::Outgoing<'_>) -> Result<()> {
        let handle = self.open(name, F_WRITE | F_CREAT | F_EXCL)?;
        let mut offset = 0u64;
        let written = outgoing.pieces(CHUNK, |chunk| {
            self.requesting(WRITE)
                .string(handle.as_bytes())
                .u64_be(offset)
                .string(chunk);
            self.request("the write")?;
            offset = u64::try_from(chunk.len())
                .ok()
                .and_then(|read| offset.checked_add(read))
                .ok_or_else(|| protocol_error("a file longer than SFTP's 2^64 bytes"))?;
            Ok(())
        });
        // Closed either way, so a part a failed write left can be removed.
        let closed = self.close(&handle);
        written.and(closed)
    }

    /// Open `name` for reading: the handle [`Self::read_at`] reads it by,
    /// closed with [`Self::close`].
    ///
    /// # Errors
    /// Where the file is not there.
    pub fn open_for_reading(&mut self, name: &str) -> Result<String> {
        self.open(name, F_READ)
    }

    /// The next chunk of the file `handle` names, from `offset`, at most
    /// one request's worth; `None` at its end.
    ///
    /// # Errors
    /// Where the read was refused or the reply was not data.
    pub fn read_at(&mut self, handle: &str, offset: u64) -> Result<Option<Vec<u8>>> {
        self.requesting(READ)
            .string(handle.as_bytes())
            .u64_be(offset)
            .u32_be(u32::try_from(CHUNK).unwrap_or(u32::MAX));
        self.send()?;
        let mut packet = self.packet()?;
        let (kind, body) = typed(&packet)?;
        match kind {
            DATA => {
                let mut reader = Cursor::new(body);
                let _id = reader.u32_be()?;
                let length = reader.string()?.len();
                // The data kept where it arrived, read whole above: the
                // type, the id and its length, nine bytes, taken off its
                // front at once.
                drop(packet.drain(..9));
                packet.truncate(length);
                Ok(Some(packet))
            }
            STATUS if code(body)? == EOF => Ok(None),
            STATUS => Err(status_error(body, "the read")),
            _ => Err(protocol_error("a reply that was neither data nor status")),
        }
    }

    /// The files in the directory, each with its stamp, its folders left
    /// out, `.` and `..` where the server says no kind.
    ///
    /// # Errors
    /// Where the directory could not be opened or listed.
    pub fn list(&mut self) -> Result<Vec<Listed>> {
        let here = match self.directory {
            "" => ".",
            directory => directory,
        };
        self.requesting(OPENDIR).string(here.as_bytes());
        self.send()?;
        let handle = self.expect_handle()?;
        self.passed_over.clear();
        let mut names = Vec::new();
        loop {
            self.requesting(READDIR).string(handle.as_bytes());
            self.send()?;
            let (kind, body) = self.recv()?;
            match kind {
                NAME => names.extend(entries(&body, &mut self.passed_over)?),
                STATUS if code(&body)? == EOF => break,
                STATUS => return Err(status_error(&body, "the listing")),
                _ => return Err(protocol_error("a reply that was neither names nor status")),
            }
        }
        self.close(&handle)?;
        names.retain(|(name, _)| name != "." && name != "..");
        Ok(names)
    }

    pub(crate) fn open(&mut self, name: &str, flags: u32) -> Result<String> {
        self.opening(name, flags)?;
        self.send()?;
        self.expect_handle()
    }

    /// An `OPEN` of `name` with `flags` and no attributes, framed for
    /// [`Self::send`].
    ///
    /// # Errors
    /// Where the name is longer than an SSH string holds.
    pub(crate) fn opening(&mut self, name: &str, flags: u32) -> Result<()> {
        let directory = self.directory;
        write_joined(self.requesting(OPEN), directory, name)?
            .u32_be(flags)
            .u32_be(0);
        Ok(())
    }

    /// Close the file or directory `handle` names.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn close(&mut self, handle: &str) -> Result<()> {
        self.requesting(CLOSE).string(handle.as_bytes());
        self.request("the close")
    }

    fn expect_handle(&mut self) -> Result<String> {
        let (kind, body) = self.recv()?;
        match kind {
            HANDLE => handle_of(&body),
            STATUS => Err(status_error(&body, "the open")),
            _ => Err(protocol_error("a reply where a handle was due")),
        }
    }

    /// Send the request framed in the kept buffer, and hold the server's
    /// status to `OK`.
    pub(crate) fn request(&mut self, what: &str) -> Result<()> {
        let status = self.status(what)?;
        if code(&status)? == OK {
            Ok(())
        } else {
            Err(status_error(&status, what))
        }
    }

    /// Send the request framed in the kept buffer: the body of the status
    /// the server answered it with.
    pub(crate) fn status(&mut self, what: &str) -> Result<Vec<u8>> {
        self.send()?;
        let (reply, body) = self.recv()?;
        if reply == STATUS {
            Ok(body)
        } else {
            Err(protocol_error(format!(
                "a reply where a status for {what} was due"
            )))
        }
    }

    pub(crate) fn id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// The kept buffer begun as a packet of `kind`: room for its length,
    /// then its type. The body is written after them, and the packet goes
    /// with [`Self::send`].
    pub(crate) fn framing(&mut self, kind: u8) -> &mut Vec<u8> {
        self.out.clear();
        self.out.u32_be(0).byte(kind)
    }

    /// [`Self::framing`] a request of `kind`, under the next id.
    pub(crate) fn requesting(&mut self, kind: u8) -> &mut Vec<u8> {
        let id = self.id();
        self.framing(kind).u32_be(id)
    }

    /// The packet [`Self::framing`] began, its length written in, in one
    /// write.
    ///
    /// # Errors
    /// Where the packet is longer than its length prefix holds, or the
    /// channel broke.
    pub(crate) fn send(&mut self) -> Result<()> {
        let Some(length) = self
            .out
            .len()
            .checked_sub(4)
            .and_then(|length| u32::try_from(length).ok())
        else {
            return Err(protocol_error(
                "an SFTP packet longer than its length prefix holds",
            ));
        };
        if let Some(prefix) = self.out.first_chunk_mut::<4>() {
            *prefix = length.to_be_bytes();
        }
        Ok(self.channel.write(&self.out)?)
    }

    /// The next packet whole, its type first.
    fn packet(&mut self) -> Result<Vec<u8>> {
        self.channel
            .read_frame()?
            .ok_or_else(|| protocol_error("the channel closed before the reply was complete"))
    }

    pub(crate) fn recv(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut packet = self.packet()?;
        let (kind, _) = typed(&packet)?;
        // The type taken off the front: the body stays where it arrived.
        packet.remove(0);
        Ok((kind, packet))
    }
}

/// `name` in `directory`, a path from where the login lands, as its pieces:
/// the directory, a slash and `name`; `name` alone where the directory is
/// empty or `name` a path from the root. Written where it is used, never
/// joined into text of its own.
#[must_use]
pub(crate) fn pieces<'n>(directory: &'n str, name: &'n str) -> [&'n str; 3] {
    let directory = directory.trim_end_matches('/');
    if directory.is_empty() || name.starts_with('/') {
        ["", "", name]
    } else {
        [directory, "/", name]
    }
}

/// `name` in `directory`, as [`pieces`] names it, written onto `out` as an
/// SSH string.
///
/// # Errors
/// Where the path is longer than an SSH string holds.
pub(crate) fn write_joined<'w>(
    out: &'w mut Vec<u8>,
    directory: &str,
    name: &str,
) -> Result<&'w mut Vec<u8>> {
    let pieces = pieces(directory, name);
    let length = pieces
        .iter()
        .try_fold(0_usize, |length, piece| length.checked_add(piece.len()))
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| protocol_error("a path longer than an SSH string holds"))?;
    out.u32_be(length);
    for piece in pieces {
        out.bytes(piece.as_bytes());
    }
    Ok(out)
}
