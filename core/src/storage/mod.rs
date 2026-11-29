// Copied from bitwarden/agent-access v0.11.0 (crates/ap-cli/src/storage), Apache-2.0.
// Copyright Bitwarden Inc. Modified by NodWarden: the three files are read and written
// through `read_private` / `write_private` below, the stores can be opened at a given path,
// and single entries can be removed or renamed without rewriting the others. The file
// formats are unchanged, so the upstream `aac` binary still reads them.

mod connection_storage;
mod identity_storage;
mod psk_storage;

pub use connection_storage::{ConnectionSummary, FileConnectionCache};
pub use identity_storage::FileIdentityStorage;
pub use psk_storage::FilePskStore;

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

/// The largest pairing file that is read. Far above any real one (a token is ~200 bytes, a
/// paired device a few kilobytes); a file beyond it is refused instead of filling memory.
pub(crate) const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Numbers the temporary files of one process, so two writers never share one.
static WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Debug)]
pub struct ClientWrites(std::sync::RwLock<bool>);

impl ClientWrites {
    pub fn active(&self) -> bool { self.guard().is_ok() }

    pub fn retire(&self) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = true;
    }

    fn guard(&self) -> std::io::Result<std::sync::RwLockReadGuard<'_, bool>> {
        let guard = self.0.read().map_err(|_| refused("pairing client retired"))?;
        if *guard { Err(refused("pairing client retired")) } else { Ok(guard) }
    }
}

fn refused(why: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why)
}

/// Reads a pairing file. It must be a regular file of this user, opened without following a
/// symlink, and no larger than `MAX_FILE_BYTES`. A file that others could read (upstream
/// writes 0644) is made private here, before its content is used. The bytes are wiped when
/// dropped: two of the three files hold key material.
pub(crate) fn read_private(path: &Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        // O_NONBLOCK: opening a FIFO someone put there must not hang the core.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused("not a regular file"));
    }
    if meta.uid() != unsafe { libc::getuid() } {
        return Err(refused("owned by another user"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(refused("too large"));
    }
    if meta.mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    // Sized up front, so the buffer is not reallocated (and its old copy left unwiped).
    let mut out = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    let mut limited = file.take(MAX_FILE_BYTES + 1);
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > MAX_FILE_BYTES {
        return Err(refused("too large"));
    }
    Ok(out)
}

/// Replaces a pairing file in one step: the content goes to a new 0600 file beside it, is
/// synced, and is renamed over the old one. A reader sees the old file or the new one, never
/// half of either, and the content is never in a file others can read. The directory is
/// created 0700 if it is missing.
pub(crate) fn write_private(path: &Path, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path"));
    };
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), WRITE_SEQ.fetch_add(1, Ordering::Relaxed)));
    let tmp = dir.join(tmp_name);
    let result = write_then_rename(&tmp, path, bytes.as_ref());
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_then_rename(tmp: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // create_new: never write through something that is already there (a symlink, too).
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nw-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn writes_are_private_whole_and_leave_no_temporary_file() {
        let dir = temp_dir("write");
        let file = dir.join("sub/psk_store.json");
        write_private(&file, b"first").unwrap();
        assert_eq!(mode(&dir.join("sub")), 0o700, "a missing directory is created private");
        assert_eq!(mode(&file), 0o600);
        // An older, world-readable file is replaced by a private one, not written into.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&file, b"second").unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(&read_private(&file).unwrap()[..], b"second");
        let left: Vec<_> = std::fs::read_dir(dir.join("sub")).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, ["psk_store.json"], "no temporary file is left behind");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_refuse_symlinks_other_kinds_and_oversized_files() {
        let dir = temp_dir("read");
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        std::fs::write(&real, b"{}").unwrap();

        // Readable by others (as upstream leaves it): made private before use.
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(&read_private(&real).unwrap()[..], b"{}");
        assert_eq!(mode(&real), 0o600);

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_private(&link).is_err(), "read through a symlink");
        assert!(read_private(&dir).is_err(), "a directory is not a pairing file");
        assert!(read_private(&dir.join("missing.json")).is_err());

        let big = dir.join("big.json");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_FILE_BYTES + 1).unwrap();
        assert!(read_private(&big).is_err(), "an oversized file was read");
        f.set_len(MAX_FILE_BYTES).unwrap();
        assert_eq!(read_private(&big).unwrap().len() as u64, MAX_FILE_BYTES);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_write_replaces_a_symlink_instead_of_following_it() {
        let dir = temp_dir("swap");
        std::fs::create_dir_all(&dir).unwrap();
        let (target, file) = (dir.join("elsewhere"), dir.join("store.json"));
        std::fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        write_private(&file, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert!(std::fs::symlink_metadata(&file).unwrap().is_file(), "the link itself was replaced");
        assert_eq!(&read_private(&file).unwrap()[..], b"new");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
