//! The far end's side of the subsystem: serving one directory held in memory
//! to whatever the client asks of it (draft-ietf-secsh-filexfer-02). Not a
//! file system — a `BTreeMap` of names to bytes, and when each was written —
//! which is all a loopback and the System Tests need to be their own
//! counterparty (ADR-0051). Several connections may serve one directory at
//! once ([`Shared`]); each request is answered whole under its lock, as a
//! file system makes each of its own. What the claim leans on is kept
//! (ADR-0024, amendment 2026-10-13): an open with `EXCL` of a name that
//! exists is refused, a rename onto a name that exists is refused, as
//! version 3 says, and a rename keeps the file's modification time
//! ([`rename`]). A name holds its folders, `in/order.edi`, and a listing
//! lists the files directly in the folder it opened, each by its name there,
//! as a file system lists a directory.

mod rename;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use xcore::lock::Locked;
use xcore::{Clock, SystemClock};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::MAX_BODY;
use net::ceiling;
use ssh::{SshRead, SshWrite};
use transport::error::{Result, protocol_error};

use crate::packet::{
    ATTR_ACMODTIME, ATTR_SIZE, ATTRS, CLOSE, DATA, EOF, EXTENDED, F_EXCL, F_TRUNC, F_WRITE,
    FAILURE, HANDLE, INIT, NAME, NO_SUCH_FILE, OK, OPEN, OPENDIR, READ, READDIR, REMOVE, RENAME,
    STAT, STATUS, VERSION, WRITE, frame, typed, utf8,
};
use crate::placing::POSIX_RENAME;
use crate::subsystem::{Files, PROTOCOL};
use ssh::channel::Channel;
use transport::claim::may_arrive;

/// One directory several connections serve at once.
pub type Shared = Arc<Mutex<Directory>>;

/// Told the name of each file a client finished writing.
pub type Told = Arc<dyn Fn(&str) + Send + Sync>;

/// The directory the far end serves: its files, when each was last
/// written, the modification time a listing gives beside its length, who
/// is told of each file that arrives, and whether it offers OpenSSH's
/// rename.
#[derive(Default)]
pub struct Directory {
    /// The files, name to bytes.
    pub files: Files,
    written: BTreeMap<String, u32>,
    newest: u32,
    told: Option<Told>,
    /// Offers no extension, as a server that speaks version 3 alone.
    bare: bool,
}

/// Everything but who is told, a closure that says nothing of itself.
impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directory")
            .field("files", &self.files)
            .field("written", &self.written)
            .field("newest", &self.newest)
            .field("bare", &self.bare)
            .finish_non_exhaustive()
    }
}

impl Directory {
    /// A directory holding `files`, none of them written since.
    #[must_use]
    pub fn new(files: Files) -> Self {
        Self {
            files,
            ..Self::default()
        }
    }

    /// The same directory, telling `told` the name of each file that
    /// arrives — written under its own name, as it is closed, or renamed
    /// into place from the name a send wrote it under ([`rename`]) — never
    /// a name no listing takes: what a far end's owner is told instead of
    /// looking (ADR-0028, amendment 2026-10-22).
    #[must_use]
    pub fn telling(mut self, told: Told) -> Self {
        self.told = Some(told);
        self
    }

    /// The same directory offering no extension, as a server that speaks
    /// version 3 alone: no rename replaces a file (`crate::placing`).
    #[must_use]
    pub fn bare(mut self) -> Self {
        self.bare = true;
        self
    }

    /// Note `name` written now: in seconds since the Unix epoch, as SFTP
    /// version 3 carries a time, and always after the write before it, so a
    /// file written again lists as changed even within one second.
    fn touch(&mut self, name: &str) {
        let now = u32::try_from(SystemClock.unix_seconds().max(0)).unwrap_or(u32::MAX);
        self.newest = now.max(self.newest.saturating_add(1));
        self.written.insert(name.to_string(), self.newest);
    }

    /// When `name` was last written; never, for a file it was given.
    fn modified(&self, name: &str) -> u32 {
        self.written.get(name).copied().unwrap_or(0)
    }
}

/// Serve the subsystem from `directory` until the client closes the
/// channel, answering every request it makes, each under the directory's
/// lock.
///
/// # Errors
/// Where a request was malformed or the socket failed.
pub fn serve(channel: &mut Channel<'_>, directory: &Mutex<Directory>) -> Result<()> {
    let mut handles: BTreeMap<String, Handle> = BTreeMap::new();
    let mut next = 0u64;
    while let Some(packet) = channel.read_frame()? {
        let (kind, body) = typed(&packet)?;
        let reply = {
            let mut held = directory.locked();
            answer(kind, body, &mut held, &mut handles, &mut next)?
        };
        channel.write(&reply)?;
    }
    Ok(())
}

/// A handle the far end handed out: a file to write, a file to read, or a
/// folder — by the prefix of its names, `in/`, empty for where the login
/// lands — and whether its entries were read.
enum Handle {
    Write(String),
    Read(String),
    Dir(bool, String),
}

/// The reply to one request against `directory`.
fn answer(
    kind: u8,
    body: &[u8],
    directory: &mut Directory,
    handles: &mut BTreeMap<String, Handle>,
    next: &mut u64,
) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(body);
    match kind {
        INIT => {
            let mut version = Vec::new();
            version.u32_be(PROTOCOL);
            if !directory.bare {
                version.string(POSIX_RENAME.as_bytes()).string(b"1");
            }
            frame(VERSION, &version)
        }
        OPEN => on_open(&mut reader, directory, handles, next),
        WRITE => on_write(&mut reader, directory, handles),
        READ => on_read(&mut reader, directory, handles),
        OPENDIR => {
            let id = reader.u32_be()?;
            let folder = match utf8(reader.string()?)?.trim_end_matches('/') {
                "" | "." => String::new(),
                path => format!("{path}/"),
            };
            let handle = format!("d{next}");
            *next += 1;
            handles.insert(handle.clone(), Handle::Dir(false, folder));
            handle_reply(id, &handle)
        }
        READDIR => on_readdir(&mut reader, directory, handles),
        CLOSE => {
            let id = reader.u32_be()?;
            let handle = utf8(reader.string()?)?;
            if let (Some(Handle::Write(name)), Some(told)) =
                (handles.remove(&handle), &directory.told)
                && may_arrive(&name)
            {
                told(&name);
            }
            status(id, OK, "closed")
        }
        REMOVE => {
            let id = reader.u32_be()?;
            let name = utf8(reader.string()?)?;
            directory.written.remove(&name);
            if directory.files.remove(&name).is_some() {
                status(id, OK, "removed")
            } else {
                status(id, NO_SUCH_FILE, "no such file")
            }
        }
        RENAME => rename::on_rename(&mut reader, directory),
        EXTENDED => rename::on_extended(&mut reader, directory),
        STAT => {
            let id = reader.u32_be()?;
            let name = utf8(reader.string()?)?;
            match directory.files.get(&name) {
                Some(bytes) => {
                    let modified = directory.modified(&name);
                    let mut body = Vec::new();
                    body.u32_be(id)
                        .u32_be(ATTR_SIZE | ATTR_ACMODTIME)
                        .u64_be(bytes.len() as u64)
                        .u32_be(modified)
                        .u32_be(modified);
                    frame(ATTRS, &body)
                }
                None => status(id, NO_SUCH_FILE, "no such file"),
            }
        }
        other => Err(protocol_error(format!("an SFTP request of type {other}"))),
    }
}

/// Open a file: for writing it is created empty, for reading it must exist.
fn on_open(
    reader: &mut Cursor<'_>,
    directory: &mut Directory,
    handles: &mut BTreeMap<String, Handle>,
    next: &mut u64,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let name = utf8(reader.string()?)?;
    let flags = reader.u32_be()?;
    let handle = format!("h{next}");
    *next += 1;
    if flags & F_WRITE != 0 {
        let exists = directory.files.contains_key(&name);
        if exists && flags & F_EXCL != 0 {
            return status(id, FAILURE, "the file exists");
        }
        if !exists || flags & F_TRUNC != 0 {
            directory.files.insert(name.clone(), Vec::new());
        }
        directory.touch(&name);
        handles.insert(handle.clone(), Handle::Write(name));
    } else if directory.files.contains_key(&name) {
        handles.insert(handle.clone(), Handle::Read(name));
    } else {
        return status(id, NO_SUCH_FILE, "no such file");
    }
    handle_reply(id, &handle)
}

/// Write data at an offset into the file the handle names.
fn on_write(
    reader: &mut Cursor<'_>,
    directory: &mut Directory,
    handles: &BTreeMap<String, Handle>,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let handle = utf8(reader.string()?)?;
    let offset = usize::try_from(reader.u64_be()?).unwrap_or(usize::MAX);
    let data = reader.string()?;
    let Some(Handle::Write(name)) = handles.get(&handle) else {
        return status(id, FAILURE, "a write to a handle not open for writing");
    };
    let end = offset.saturating_add(data.len());
    if let Err(refused) = ceiling::within(end, MAX_BODY, "Xmip holds of one file") {
        return status(id, FAILURE, &refused.message);
    }
    let name = name.clone();
    let file = directory.files.entry(name.clone()).or_default();
    if file.len() < end {
        file.resize(end, 0);
    }
    file[offset..end].copy_from_slice(data);
    directory.touch(&name);
    status(id, OK, "written")
}

/// Read data at an offset from the file the handle names.
fn on_read(
    reader: &mut Cursor<'_>,
    directory: &Directory,
    handles: &BTreeMap<String, Handle>,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let handle = utf8(reader.string()?)?;
    let offset = usize::try_from(reader.u64_be()?).unwrap_or(usize::MAX);
    let want = reader.u32_be()? as usize;
    let Some(Handle::Read(name)) = handles.get(&handle) else {
        return status(id, FAILURE, "a read from a handle not open for reading");
    };
    let file = directory.files.get(name).map_or_default(Vec::as_slice);
    if offset >= file.len() {
        return status(id, EOF, "end of file");
    }
    let end = file.len().min(offset.saturating_add(want));
    data_reply(id, &file[offset..end])
}

/// List the directory once, then say end of directory.
fn on_readdir(
    reader: &mut Cursor<'_>,
    directory: &Directory,
    handles: &mut BTreeMap<String, Handle>,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let handle = utf8(reader.string()?)?;
    match handles.get_mut(&handle) {
        Some(Handle::Dir(read, folder)) if !*read => {
            *read = true;
            name_reply(id, directory, folder)
        }
        Some(Handle::Dir(..)) => status(id, EOF, "end of directory"),
        _ => status(id, FAILURE, "a readdir on a handle that is not a directory"),
    }
}

fn handle_reply(id: u32, handle: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.u32_be(id).string(handle.as_bytes());
    frame(HANDLE, &body)
}

fn data_reply(id: u32, data: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.u32_be(id).string(data);
    frame(DATA, &body)
}

/// Every file directly in the folder whose names start `folder`, each by
/// its name there, with its length and its modification time.
fn name_reply(id: u32, directory: &Directory, folder: &str) -> Result<Vec<u8>> {
    let listed: Vec<(&String, &str, &Vec<u8>)> = directory
        .files
        .iter()
        .filter_map(|(path, bytes)| {
            let name = path.strip_prefix(folder)?;
            (!name.contains('/')).then_some((path, name, bytes))
        })
        .collect();
    let count = u32::try_from(listed.len())
        .map_err(|_| protocol_error("a listing of more names than SFTP's count holds"))?;
    let mut body = Vec::new();
    body.u32_be(id).u32_be(count);
    for (path, name, bytes) in listed {
        let modified = directory.modified(path);
        body.string(name.as_bytes())
            .string(name.as_bytes())
            .u32_be(ATTR_SIZE | ATTR_ACMODTIME)
            .u64_be(bytes.len() as u64)
            .u32_be(modified)
            .u32_be(modified);
    }
    frame(NAME, &body)
}

fn status(id: u32, code: u32, message: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.u32_be(id)
        .u32_be(code)
        .string(message.as_bytes())
        .string(b"");
    frame(STATUS, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{code, entries};
    use crate::subsystem::Stamp;

    fn open_write(files: &mut Directory, handles: &mut BTreeMap<String, Handle>) -> String {
        let mut open = Vec::new();
        open.u32_be(1)
            .string(b"probe.bin")
            .u32_be(F_WRITE)
            .u32_be(0);
        let reply = answer(OPEN, &open, files, handles, &mut 0).expect("open");
        let mut reader = Cursor::new(&reply[5..]);
        let _id = reader.u32_be().expect("id");
        utf8(reader.string().expect("handle")).expect("utf8")
    }

    #[test]
    fn a_write_then_a_read_returns_the_same_bytes_through_the_far_end() {
        let mut files = Directory::default();
        let mut handles = BTreeMap::new();
        let handle = open_write(&mut files, &mut handles);
        let mut write = Vec::new();
        write
            .u32_be(2)
            .string(handle.as_bytes())
            .u64_be(0)
            .string(b"hello world");
        answer(WRITE, &write, &mut files, &mut handles, &mut 1).expect("write");
        assert_eq!(
            files.files.get("probe.bin").expect("stored"),
            b"hello world"
        );
    }

    #[test]
    fn a_write_past_what_the_far_end_holds_is_refused_before_it_is_allocated() {
        let mut files = Directory::default();
        let mut handles = BTreeMap::new();
        let handle = open_write(&mut files, &mut handles);
        let mut write = Vec::new();
        write
            .u32_be(2)
            .string(handle.as_bytes())
            .u64_be(u64::MAX - 4)
            .string(b"hello");
        let reply = answer(WRITE, &write, &mut files, &mut handles, &mut 1).expect("answered");
        assert_eq!(reply[4], STATUS);
        assert_eq!(code(&reply[5..]).expect("code"), FAILURE);
        assert!(files.files.get("probe.bin").is_none_or(Vec::is_empty));
    }

    #[test]
    fn a_read_past_the_end_is_an_end_of_file_status() {
        let mut files = Directory::default();
        files.files.insert("a".to_string(), b"xy".to_vec());
        let mut handles = BTreeMap::new();
        handles.insert("h0".to_string(), Handle::Read("a".to_string()));
        let mut read = Vec::new();
        read.u32_be(9).string(b"h0").u64_be(2).u32_be(10);
        let reply = answer(READ, &read, &mut files, &mut handles, &mut 1).expect("read");
        assert_eq!(reply[4], STATUS);
        assert_eq!(code(&reply[5..]).expect("code"), EOF);
    }

    #[test]
    fn a_readdir_lists_once_with_stamps_then_says_end_of_directory() {
        let mut files = Directory::default();
        files.files.insert("one".to_string(), Vec::new());
        files.files.insert("two".to_string(), b"xy".to_vec());
        let mut handles = BTreeMap::new();
        handles.insert("d0".to_string(), Handle::Dir(false, String::new()));
        let mut readdir = Vec::new();
        readdir.u32_be(1).string(b"d0");
        let first = answer(READDIR, &readdir, &mut files, &mut handles, &mut 1).expect("dir");
        assert_eq!(first[4], NAME);
        let listed = entries(&first[5..]).expect("names");
        let stamped = |name: &str, length| {
            let modified = 0;
            (name.to_string(), Some(Stamp { length, modified }))
        };
        assert_eq!(listed, vec![stamped("one", 0), stamped("two", 2)]);
        let mut again = Vec::new();
        again.u32_be(2).string(b"d0");
        let end = answer(READDIR, &again, &mut files, &mut handles, &mut 1).expect("end");
        assert_eq!(code(&end[5..]).expect("code"), EOF);
    }

    #[test]
    fn a_file_written_again_lists_with_another_modification_time() {
        let mut files = Directory::default();
        let mut handles = BTreeMap::new();
        open_write(&mut files, &mut handles);
        let first = files.modified("probe.bin");
        assert!(first > 0, "written now");
        open_write(&mut files, &mut handles);
        assert!(
            files.modified("probe.bin") > first,
            "within the same second too"
        );
    }

    #[test]
    fn its_owner_is_told_each_file_a_client_finished_writing() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let telling = Arc::clone(&heard);
        let told: Told = Arc::new(move |name: &str| {
            telling.locked().push(name.to_string());
        });
        let mut files = Directory::default().telling(told);
        let mut handles = BTreeMap::new();
        let handle = open_write(&mut files, &mut handles);
        assert!(
            heard.lock().expect("heard").is_empty(),
            "not before it closes"
        );
        let mut close = Vec::new();
        close.u32_be(3).string(handle.as_bytes());
        answer(CLOSE, &close, &mut files, &mut handles, &mut 1).expect("closed");
        assert_eq!(*heard.lock().expect("heard"), ["probe.bin"]);
    }

    /// Open problem 262, 2026-12-05: a listing listed every file whatever
    /// folder it opened, as the client listed where the login lands.
    #[test]
    fn a_listing_lists_the_files_directly_in_the_folder_it_opened() {
        let mut files = Directory::default();
        for name in [
            "root.edi",
            "in/a.edi",
            "in/b.edi",
            "in/old/c.edi",
            "inner.edi",
        ] {
            files.files.insert(name.to_string(), b"x".to_vec());
        }
        let mut handles = BTreeMap::new();
        let listed = |path: &str, files: &mut Directory, handles: &mut BTreeMap<_, _>| {
            let mut opendir = Vec::new();
            opendir.u32_be(1).string(path.as_bytes());
            let opened = answer(OPENDIR, &opendir, files, handles, &mut 0).expect("opened");
            let mut readdir = Vec::new();
            // The handle, past the frame, the id and its length.
            readdir.u32_be(2).string(&opened[13..]);
            let names = answer(READDIR, &readdir, files, handles, &mut 0).expect("listed");
            let names = entries(&names[5..]).expect("names");
            names.into_iter().map(|(name, _)| name).collect::<Vec<_>>()
        };
        assert_eq!(listed("in", &mut files, &mut handles), ["a.edi", "b.edi"]);
        assert_eq!(listed("in/", &mut files, &mut handles), ["a.edi", "b.edi"]);
        assert_eq!(
            listed(".", &mut files, &mut handles),
            ["inner.edi", "root.edi"]
        );
    }

    #[test]
    fn an_unknown_request_type_is_refused() {
        let mut files = Directory::default();
        let mut handles = BTreeMap::new();
        assert!(answer(199, &[], &mut files, &mut handles, &mut 0).is_err());
    }
}
