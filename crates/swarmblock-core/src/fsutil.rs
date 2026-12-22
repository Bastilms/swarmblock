//! Filesystem helpers shared by the client, the bouncer and the bouncer agent: private
//! directories, atomic writes and secret files. The permission checks apply on Unix;
//! under Windows the ACLs of the installation determine access (see README).

use std::io::{Read, Write};
use std::path::Path;

/// Error of the helpers; the crates map it to their own error type.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// Refused by an ownership, permission or content rule, or an unusable path.
    #[error("{0}")]
    Config(String),
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Result of the filesystem helpers.
pub type Result<T> = std::result::Result<T, FsError>;

/// Upper limit for secret files (token, credentials, keys).
const MAX_SECRET_FILE: u64 = 64 * 1024;

/// `O_NOFOLLOW` as an `open(2)` flag.
#[cfg(unix)]
#[must_use]
pub fn o_nofollow() -> i32 {
    i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0)
}

#[cfg(unix)]
mod sys {
    use super::{FsError, Result};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    pub const SECRET_FORBIDDEN: u32 = 0o077;
    pub const TRUST_FORBIDDEN: u32 = 0o022;

    /// Owner rule: the effective uid; with `root_any_owner` a root process also accepts
    /// another owner (see [`super::ensure_private_dir_root_any_owner`]).
    pub fn owner_allowed(owner: u32, euid: u32, root_any_owner: bool) -> bool {
        owner == euid || (euid == 0 && root_any_owner)
    }

    /// Directory with exactly mode 0700; if it is missing, it is created (with parents).
    /// Symlinks and directories of another user are refused, never chmod-ed.
    pub fn owned_private_dir(path: &Path, root_any_owner: bool) -> Result<()> {
        let bad = |m: String| FsError::Config(format!("directory {}: {m}", path.display()));
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::DirBuilder::new().mode(0o700).create(path)?;
            }
            Err(e) => return Err(e.into()),
        }
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_dir() {
            return Err(bad("not a directory (symlinks are refused)".into()));
        }
        let euid = rustix::process::geteuid().as_raw();
        if !owner_allowed(meta.uid(), euid, root_any_owner) {
            return Err(bad(format!(
                "owned by uid {}, expected the effective uid {euid}",
                meta.uid()
            )));
        }
        if meta.mode() & 0o7777 != 0o700 {
            return Err(bad(format!(
                "mode {:o} instead of 0700 (fix it manually; no automatic chmod)",
                meta.mode() & 0o7777
            )));
        }
        Ok(())
    }

    pub fn create_new(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
    }

    pub fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(super::o_nofollow())
            .open(path)
    }

    /// `forbidden`: permission bits that must not be set; owner root or the own user.
    pub fn check_meta(file: &std::fs::File, path: &Path, forbidden: u32, hint: &str) -> Result<()> {
        let bad = |m: String| FsError::Config(format!("file {}: {m}", path.display()));
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(bad("not a regular file".into()));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(bad(format!("owned by uid {}", meta.uid())));
        }
        if meta.mode() & forbidden != 0 {
            return Err(bad(format!(
                "mode {:o} is too permissive ({hint})",
                meta.mode() & 0o7777
            )));
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod sys {
    use super::{FsError, Result};
    use std::path::Path;

    pub const SECRET_FORBIDDEN: u32 = 0;
    pub const TRUST_FORBIDDEN: u32 = 0;

    pub fn owned_private_dir(path: &Path, _root_any_owner: bool) -> Result<()> {
        std::fs::create_dir_all(path)?;
        Ok(())
    }

    pub fn create_new(path: &Path, _mode: u32) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }

    pub fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(path)
    }

    pub fn check_meta(
        file: &std::fs::File,
        path: &Path,
        _forbidden: u32,
        _hint: &str,
    ) -> Result<()> {
        if !file.metadata()?.is_file() {
            return Err(FsError::Config(format!(
                "file {}: not a regular file",
                path.display()
            )));
        }
        Ok(())
    }
}

pub use sys::{check_meta, open_nofollow, SECRET_FORBIDDEN, TRUST_FORBIDDEN};

/// Creates `path` (recursively); under Unix with mode 0700. An existing directory must
/// belong to the effective user, have mode 0700 and must not be a symlink; it is never
/// chmod-ed. This is the default for long-running processes, also when they run as root.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    sys::owned_private_dir(path, false)
}

/// Like [`ensure_private_dir`], but a root process also accepts a directory of another
/// owner. Only for root runs on a service user's state directory: `enroll` hands the
/// directory to its service user, and root admin subcommands work on it. Non-root
/// processes get the strict rule.
pub fn ensure_private_dir_root_any_owner(path: &Path) -> Result<()> {
    sys::owned_private_dir(path, true)
}

/// Writes `data` atomically (temporary file in the same directory, `fsync`,
/// `rename`); under Unix the file gets the permissions `mode`.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| FsError::Config(format!("{} has no parent directory", path.display())))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FsError::Config(format!("{} has no file name", path.display())))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::now_v7()));
    let result = (|| -> std::io::Result<()> {
        let mut f = sys::create_new(&tmp, mode)?;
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
pub fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Reads a file of at most `max` bytes: no symlink (`O_NOFOLLOW`), regular file, owner
/// root or the own user, and none of the `forbidden` permission bits.
pub fn read_limited(path: &Path, max: u64, forbidden: u32, hint: &str) -> Result<Vec<u8>> {
    let mut file = sys::open_nofollow(path).map_err(|e| {
        FsError::Config(format!(
            "cannot open {} (symlinks are refused): {e}",
            path.display()
        ))
    })?;
    sys::check_meta(&file, path, forbidden, hint)?;
    let mut data = Vec::new();
    (&mut file).take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(FsError::Config(format!(
            "file {} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(data)
}

/// Reads a secret file (text): no symlink, regular file, owner root or own user, no
/// rights for group/others (at most 0600), UTF-8, at most 64 KiB.
pub fn read_secret_file(path: &Path) -> Result<String> {
    let data = read_secret_bytes(path)?;
    String::from_utf8(data)
        .map_err(|_| FsError::Config(format!("secret file {}: not valid UTF-8", path.display())))
}

/// Like [`read_secret_file`], returns the raw bytes (binary secret files).
pub fn read_secret_bytes(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, MAX_SECRET_FILE, SECRET_FORBIDDEN, "use 0600")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Temporary directory for these tests.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("swb-core-fsutil-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn atomic_write_sets_mode_and_replaces() {
        let t = TempDir::new();
        let p = t.path().join("f");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(mode_of(&p), 0o600);
        // no leftovers
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn private_dir_is_0700() {
        let t = TempDir::new();
        let d = t.path().join("a").join("b");
        ensure_private_dir(&d).unwrap();
        assert_eq!(mode_of(&d), 0o700);
        ensure_private_dir(&d).unwrap();
    }

    #[test]
    fn private_dir_refuses_foreign_mode_without_chmod() {
        let t = TempDir::new();
        let d = t.path().join("a");
        ensure_private_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = ensure_private_dir(&d).unwrap_err().to_string();
        assert!(e.contains("instead of 0700"), "{e}");
        assert_eq!(mode_of(&d), 0o755);
        // a file instead of a directory
        let f = t.path().join("file");
        std::fs::write(&f, "x").unwrap();
        assert!(ensure_private_dir(&f).is_err());
    }

    #[test]
    fn symlinked_private_dir_is_refused() {
        let t = TempDir::new();
        let d = t.path().join("real");
        ensure_private_dir(&d).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        let e = ensure_private_dir(&link).unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
    }

    #[test]
    fn owner_rule_strict_and_root_variant() {
        use super::sys::owner_allowed;
        // Non-root: only the effective user, with or without the root variant.
        assert!(owner_allowed(1000, 1000, false));
        assert!(owner_allowed(1000, 1000, true));
        assert!(!owner_allowed(0, 1000, false));
        assert!(!owner_allowed(2000, 1000, true));
        // Root: strict refuses another owner, the variant accepts it.
        assert!(owner_allowed(0, 0, false));
        assert!(!owner_allowed(1000, 0, false));
        assert!(owner_allowed(1000, 0, true));
    }

    #[test]
    fn secret_file_rules() {
        let t = TempDir::new();
        let p = t.path().join("tok");
        std::fs::write(&p, "secret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&p).unwrap(), "secret\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let e = read_secret_file(&p).unwrap_err().to_string();
        assert!(e.contains("0600"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_secret_file(&link).is_err());
        assert!(read_secret_file(&t.path().join("missing")).is_err());
    }

    #[test]
    fn sync_dir_accepts_existing_directory() {
        let t = TempDir::new();
        sync_dir(t.path()).unwrap();
        assert!(sync_dir(&t.path().join("missing")).is_err());
    }
}
