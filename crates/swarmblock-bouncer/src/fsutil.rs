//! Bouncer filesystem helpers: file locks and change signatures. Private directories,
//! atomic writes, `fsync` and secret files live in `swarmblock_core::fsutil`.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use swarmblock_core::fsutil::o_nofollow;

use crate::error::{BouncerError, Result};

/// Runs `f` under an exclusive file lock (`flock`) on `lock_path`
/// (protects read-modify-write between daemon and CLI). The lock file
/// is created with 0600 if needed.
pub fn with_lock<T>(lock_path: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(o_nofollow())
        .open(lock_path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| BouncerError::Io(e.into()))?;
    let result = f();
    let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::Unlock);
    result
}

/// Change signature of a file (change time, length, inode); `None` if
/// the file is missing. An atomic replacement changes the inode.
#[must_use]
pub fn file_signature(path: &Path) -> Option<(i64, i64, u64, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.mtime(), m.mtime_nsec(), m.len(), m.ino()))
}

/// Temporary directory for tests.
#[cfg(test)]
pub struct TempDir(pub std::path::PathBuf);

#[cfg(test)]
#[allow(clippy::new_without_default)]
impl TempDir {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("swb-bouncer-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
