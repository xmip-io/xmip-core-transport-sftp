//! The far end's listing: `OPENDIR` hands out a handle on a folder, and
//! `READDIR` lists the files and folders directly in it once, each by its name
//! there, a file with its length and modification time, a folder as one, then says end of directory
//! (draft-ietf-secsh-filexfer-02, section 6.7).

use std::collections::{BTreeMap, BTreeSet};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use ssh::{SshRead, SshWrite};
use transport::error::{Result, protocol_error};

use super::{Directory, Handle, handed, handle_reply, status};
use crate::packet::{
    ATTR_ACMODTIME, ATTR_PERMISSIONS, ATTR_SIZE, EOF, FAILURE, FOLDER, NAME, frame,
};

/// `OPENDIR`: a handle on the folder named — `in/`, or empty for where the
/// login lands — its entries not yet listed.
pub(super) fn on_opendir(
    reader: &mut Cursor<'_>,
    handles: &mut BTreeMap<String, Handle>,
    next: &mut u64,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let folder = match reader.text()?.trim_end_matches('/') {
        "" | "." => String::new(),
        path => format!("{path}/"),
    };
    let handle = handed('d', next)?;
    let reply = handle_reply(id, &handle);
    let listed = Handle::Dir {
        listed: false,
        folder,
    };
    handles.insert(handle, listed);
    reply
}

/// List the directory once, then say end of directory.
pub(super) fn on_readdir(
    reader: &mut Cursor<'_>,
    directory: &Directory,
    handles: &mut BTreeMap<String, Handle>,
) -> Result<Vec<u8>> {
    let id = reader.u32_be()?;
    let handle = reader.text()?;
    match handles.get_mut(handle) {
        Some(Handle::Dir { listed, folder }) if !*listed => {
            *listed = true;
            name_reply(id, directory, folder)
        }
        Some(Handle::Dir { .. }) => status(id, EOF, "end of directory"),
        _ => status(id, FAILURE, "a readdir on a handle that is not a directory"),
    }
}

/// Every file directly in the folder whose names start `folder`, each by
/// its name there, with its length and its modification time, and every
/// folder there that holds one, its permissions saying it is a folder.
fn name_reply(id: u32, directory: &Directory, folder: &str) -> Result<Vec<u8>> {
    let listed: Vec<(&String, &str, &Vec<u8>)> = directory
        .files
        .iter()
        .filter_map(|(path, bytes)| {
            let name = path.strip_prefix(folder)?;
            (!name.contains('/')).then_some((path, name, bytes))
        })
        .collect();
    let folders: BTreeSet<&str> = directory
        .files
        .keys()
        .filter_map(|path| Some(path.strip_prefix(folder)?.split_once('/')?.0))
        .collect();
    let count = u32::try_from(listed.len().saturating_add(folders.len()))
        .map_err(|e| protocol_error(format!("more names than SFTP's count holds: {e}")))?;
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
    for name in folders {
        body.string(name.as_bytes())
            .string(name.as_bytes())
            .u32_be(ATTR_PERMISSIONS)
            .u32_be(FOLDER);
    }
    frame(NAME, &body)
}
