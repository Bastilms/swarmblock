//! Filesystem helpers: private directories and atomic writing.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::OFlags;

use crate::error::{ClientError, Result};

/// Creates `path` (recursively) and sets the directory permissions to 0700.
pub(crate) fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Writes `data` atomically (temporary file in the same directory, `fsync`,
/// `rename`); the file gets the permissions `mode`.
pub(crate) fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().ok_or_else(|| {
        ClientError::Config(format!("{} has no parent directory", path.display()))
    })?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ClientError::Config(format!("{} has no file name", path.display())))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::now_v7()));
    let result = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// `fsync` on the directory, so that renames and deletions are durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// `O_NOFOLLOW` as an `open(2)` flag.
pub(crate) fn o_nofollow() -> i32 {
    i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or(0)
}

/// `O_NOFOLLOW | O_NONBLOCK` as `open(2)` flags.
pub(crate) fn o_nofollow_nonblock() -> i32 {
    i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits()).unwrap_or(0)
}

/// Effective UID of the own process.
pub(crate) fn process_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Upper limit for files read as trusted (config, keys).
const MAX_TRUSTED_FILE: u64 = 1024 * 1024;

/// Content of a checked file, including the owners of the file and its directory.
#[derive(Debug)]
pub(crate) struct TrustedFile {
    pub data: Vec<u8>,
    pub file_uid: u32,
    pub dir_uid: u32,
}

impl TrustedFile {
    /// Rejects if the file or directory
    /// is owned by the (unprivileged) peer UID.
    pub fn reject_owner(&self, uid: u32, path: &Path) -> Result<()> {
        if self.file_uid == uid || self.dir_uid == uid {
            return Err(ClientError::Config(format!(
                "{} (or its directory) is owned by the IPC peer uid {uid}: refusing to trust it",
                path.display()
            )));
        }
        Ok(())
    }
}

fn check_owner_and_mode(path: &Path, m: &std::fs::Metadata, what: &str, euid: u32) -> Result<()> {
    let uid = m.uid();
    if uid != 0 && uid != euid {
        return Err(ClientError::Config(format!(
            "{what} {} is owned by uid {uid} (expected root or uid {euid})",
            path.display()
        )));
    }
    if m.mode() & 0o022 != 0 {
        return Err(ClientError::Config(format!(
            "{what} {} is group- or world-writable (mode {:o})",
            path.display(),
            m.mode() & 0o7777
        )));
    }
    Ok(())
}

/// Reads a security-relevant file (trust anchor, enforcer config):
/// neither the file nor its direct parent directory may be a symlink; both
/// must belong to root or to the own process UID and must not be
/// group- or world-writable. Checked via `fstat` on the opened
/// handle (`O_NOFOLLOW`, no TOCTOU).
pub(crate) fn read_trusted(path: &Path) -> Result<TrustedFile> {
    let euid = process_euid();
    let dir_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let open_err = |what: &str, p: &Path, e: std::io::Error| {
        // Linux returns ELOOP for symlinks, but ENOTDIR with O_DIRECTORY.
        let code = e.raw_os_error();
        if code == Some(rustix::io::Errno::LOOP.raw_os_error())
            || (what == "directory" && code == Some(rustix::io::Errno::NOTDIR.raw_os_error()))
        {
            ClientError::Config(format!(
                "{what} {} must be a real {what}, not a symlink",
                p.display()
            ))
        } else {
            ClientError::Config(format!("cannot read {what} {}: {e}", p.display()))
        }
    };
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow() | i32::try_from(OFlags::DIRECTORY.bits()).unwrap_or(0))
        .open(dir_path)
        .map_err(|e| open_err("directory", dir_path, e))?;
    let dir_meta = dir.metadata()?;
    check_owner_and_mode(dir_path, &dir_meta, "directory", euid)?;

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow())
        .open(path)
        .map_err(|e| open_err("file", path, e))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ClientError::Config(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    check_owner_and_mode(path, &meta, "file", euid)?;
    let mut data = Vec::new();
    (&mut file)
        .take(MAX_TRUSTED_FILE + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_TRUSTED_FILE {
        return Err(ClientError::Config(format!(
            "{} is larger than {MAX_TRUSTED_FILE} bytes",
            path.display()
        )));
    }
    Ok(TrustedFile {
        data,
        file_uid: meta.uid(),
        dir_uid: dir_meta.uid(),
    })
}

/// Reads a private key: no symlink, regular file, owner
/// root or the own process UID, neither group- nor world-accessible
/// (`mode & 0o077 == 0`). Checked via `fstat` on the opened handle.
pub(crate) fn read_private_key(path: &Path) -> Result<Vec<u8>> {
    let euid = process_euid();
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow())
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                ClientError::Config(format!("key file {} must not be a symlink", path.display()))
            } else {
                ClientError::Config(format!("cannot read key file {}: {e}", path.display()))
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ClientError::Config(format!(
            "key file {} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(ClientError::Config(format!(
            "key file {} is owned by uid {} (expected root or uid {euid})",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(ClientError::Config(format!(
            "key file {} is accessible by group or others (mode {:o}); use 0600",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let mut data = Vec::new();
    (&mut file)
        .take(MAX_TRUSTED_FILE + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_TRUSTED_FILE {
        return Err(ClientError::Config(format!(
            "key file {} is larger than {MAX_TRUSTED_FILE} bytes",
            path.display()
        )));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn trusted_dir() -> TempDir {
        let t = TempDir::new();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        t
    }

    fn put(dir: &Path, mode: u32) -> std::path::PathBuf {
        let p = dir.join("master.pub");
        std::fs::write(&p, b"key").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn trusted_read_accepts_own_0644_file() {
        let t = trusted_dir();
        let p = put(t.path(), 0o644);
        let f = read_trusted(&p).unwrap();
        assert_eq!(f.data, b"key");
        assert_eq!(f.file_uid, process_euid());
        assert!(f.reject_owner(process_euid(), &p).is_err());
        assert!(f.reject_owner(process_euid().wrapping_add(1), &p).is_ok());
    }

    #[test]
    fn trusted_read_rejects_symlink_file() {
        let t = trusted_dir();
        let real = put(t.path(), 0o644);
        let link = t.path().join("link.pub");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let e = read_trusted(&link).unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
    }

    #[test]
    fn trusted_read_rejects_symlink_parent() {
        let t = trusted_dir();
        let real_dir = t.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        put(&real_dir, 0o644);
        let link = t.path().join("linkdir");
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();
        let e = read_trusted(&link.join("master.pub"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("symlink"), "{e}");
    }

    #[test]
    fn trusted_read_rejects_group_and_world_writable() {
        let t = trusted_dir();
        for mode in [0o664, 0o646] {
            let p = put(t.path(), mode);
            let e = read_trusted(&p).unwrap_err().to_string();
            assert!(e.contains("writable"), "{e}");
        }
    }

    #[test]
    fn trusted_read_rejects_writable_parent_directory() {
        let t = trusted_dir();
        let p = put(t.path(), 0o644);
        for mode in [0o757, 0o775] {
            std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let e = read_trusted(&p).unwrap_err().to_string();
            assert!(e.contains("directory") && e.contains("writable"), "{e}");
        }
    }

    #[test]
    fn atomic_write_sets_mode_and_replaces() {
        let t = TempDir::new();
        let p = t.path().join("f");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // no leftovers
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn private_dir_is_0700() {
        let t = TempDir::new();
        let d = t.path().join("a").join("b");
        ensure_private_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn private_key_checks() {
        let t = TempDir::new();
        let p = t.path().join("k.pem");
        std::fs::write(&p, b"key").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_key(&p).unwrap(), b"key");
        for mode in [0o640, 0o604, 0o660, 0o644] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = read_private_key(&p).unwrap_err().to_string();
            assert!(e.contains("group or others"), "{e}");
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("link.pem");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        let e = read_private_key(&link).unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
        assert!(read_private_key(&t.path().join("missing")).is_err());
    }
}
