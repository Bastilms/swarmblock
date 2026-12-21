//! Filesystem helpers: private directories, atomic writing, secret and trust files.
//! The permission checks apply on Unix; under Windows the ACLs of the installation
//! determine access (see README).

use std::io::{Read, Write};
use std::path::Path;

use crate::error::{AgentError, Result};

/// Upper limit for secret files (token).
const MAX_SECRET_FILE: u64 = 64 * 1024;
/// Upper limit for key/CA files.
pub const MAX_TRUST_FILE: u64 = 256 * 1024;

#[cfg(unix)]
mod sys {
    use super::{AgentError, Result};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn private_dir(path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    pub fn create_new(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
    }

    fn o_nofollow() -> i32 {
        i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0)
    }

    pub fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(o_nofollow())
            .open(path)
    }

    /// `forbidden`: permission bits that must not be set.
    pub fn check_meta(file: &std::fs::File, path: &Path, forbidden: u32, hint: &str) -> Result<()> {
        let bad = |m: String| AgentError::Config(format!("file {}: {m}", path.display()));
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

    /// Directory of the own user with exactly mode 0700; if it is missing, it is
    /// created (with parents). Foreign directories and symlinks are not adjusted
    /// but rejected.
    pub fn owned_private_dir(path: &Path) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let bad = |m: String| AgentError::Config(format!("directory {}: {m}", path.display()));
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
        if meta.uid() != euid {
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

    /// Executable that a privileged process starts: owner root (or own user),
    /// not writable for group/others; no parent directory may be writable for
    /// others (except with sticky bit).
    pub fn check_exec(path: &Path) -> Result<()> {
        let bad = |m: String| AgentError::Config(format!("program {}: {m}", path.display()));
        let real =
            std::fs::canonicalize(path).map_err(|e| bad(format!("cannot be resolved: {e}")))?;
        let meta = std::fs::metadata(&real)?;
        if !meta.is_file() {
            return Err(bad("not a regular file".into()));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(bad(format!("owned by uid {}", meta.uid())));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(bad(format!(
                "mode {:o} is writable by group or others",
                meta.mode() & 0o7777
            )));
        }
        for dir in real.ancestors().skip(1) {
            let m = std::fs::metadata(dir)?;
            let mode = m.mode();
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return Err(bad(format!(
                    "parent directory {} is writable by others",
                    dir.display()
                )));
            }
            if m.uid() != 0 && m.uid() != euid {
                return Err(bad(format!(
                    "parent directory {} is owned by uid {}",
                    dir.display(),
                    m.uid()
                )));
            }
        }
        Ok(())
    }

    pub const SECRET_FORBIDDEN: u32 = 0o077;
    pub const TRUST_FORBIDDEN: u32 = 0o022;
}

#[cfg(not(unix))]
mod sys {
    use super::{AgentError, Result};
    use std::path::Path;

    pub fn private_dir(path: &Path) -> Result<()> {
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
            return Err(AgentError::Config(format!(
                "file {}: not a regular file",
                path.display()
            )));
        }
        Ok(())
    }

    pub fn owned_private_dir(path: &Path) -> Result<()> {
        private_dir(path)
    }

    pub fn check_exec(_path: &Path) -> Result<()> {
        Ok(())
    }

    pub const SECRET_FORBIDDEN: u32 = 0;
    pub const TRUST_FORBIDDEN: u32 = 0;
}

/// Creates `path` (recursively); under Unix with rights 0700.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    sys::private_dir(path)
}

/// State directory of the privileged process: if missing, it is created with
/// 0700; an existing directory must belong to the effective user and have
/// mode 0700 and must not be a symlink (otherwise an error; no silent `chmod` on
/// foreign directories). Under Windows the ACL of the installation applies.
pub fn ensure_owned_private_dir(path: &Path) -> Result<()> {
    sys::owned_private_dir(path)
}

/// Checks a program started by the privileged process (owner root or own user,
/// not group/world-writable, parent directories not world-writable).
/// Under Windows without check.
pub fn check_exec_path(path: &Path) -> Result<()> {
    sys::check_exec(path)
}

/// Reads a state file of the privileged process: no symlink
/// (`O_NOFOLLOW`), regular file, owner root or own user,
/// not group/world-writable, at most `max` bytes. `Ok(None)` if the
/// file is missing.
pub fn read_state_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    match sys::open_nofollow(path) {
        Ok(mut file) => {
            sys::check_meta(
                &file,
                path,
                sys::TRUST_FORBIDDEN,
                "must not be writable by group or others",
            )?;
            let mut data = Vec::new();
            (&mut file).take(max + 1).read_to_end(&mut data)?;
            if data.len() as u64 > max {
                return Err(AgentError::Config(format!(
                    "file {} is larger than {max} bytes",
                    path.display()
                )));
            }
            Ok(Some(data))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AgentError::Config(format!(
            "cannot open {} (symlinks are refused): {e}",
            path.display()
        ))),
    }
}

/// Writes `data` atomically (temporary file in the same directory, `fsync`,
/// `rename`); under Unix the file keeps the permissions `mode`.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| AgentError::Config(format!("{} has no parent directory", path.display())))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AgentError::Config(format!("{} has no file name", path.display())))?;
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

fn read_limited(path: &Path, max: u64, forbidden: u32, hint: &str) -> Result<Vec<u8>> {
    let mut file = sys::open_nofollow(path).map_err(|e| {
        AgentError::Config(format!(
            "cannot open {} (symlinks are refused): {e}",
            path.display()
        ))
    })?;
    sys::check_meta(&file, path, forbidden, hint)?;
    let mut data = Vec::new();
    (&mut file).take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(AgentError::Config(format!(
            "file {} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(data)
}

/// Reads a secret file (text): no symlink, regular file,
/// owner root or own user, no rights for group/others
/// (at most 0600), UTF-8, at most 64 KiB.
pub fn read_secret_file(path: &Path) -> Result<String> {
    let data = read_limited(path, MAX_SECRET_FILE, sys::SECRET_FORBIDDEN, "use 0600")?;
    String::from_utf8(data)
        .map_err(|_| AgentError::Config(format!("secret file {}: not valid UTF-8", path.display())))
}

/// Like [`read_secret_file`], returns the raw bytes (binary secret files).
pub fn read_secret_bytes(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, MAX_SECRET_FILE, sys::SECRET_FORBIDDEN, "use 0600")
}

/// Reads a public but integrity-critical file (master key,
/// pinned CA): no symlink, regular file, owner root or own
/// user, not writable for group/others.
pub fn read_trusted_file(path: &Path) -> Result<Vec<u8>> {
    read_limited(
        path,
        MAX_TRUST_FILE,
        sys::TRUST_FORBIDDEN,
        "must not be writable by group or others",
    )
}

/// Temporary directory for tests.
#[cfg(test)]
pub struct TempDir(pub std::path::PathBuf);

#[cfg(test)]
#[allow(clippy::new_without_default)]
impl TempDir {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("swb-agent-{}", uuid::Uuid::now_v7()));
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn atomic_write_sets_mode_and_replaces() {
        let t = TempDir::new();
        let p = t.path().join("f");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn secret_file_rules() {
        let t = TempDir::new();
        let p = t.path().join("tok");
        std::fs::write(&p, "secret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&p).unwrap(), "secret\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_secret_file(&p)
            .unwrap_err()
            .to_string()
            .contains("too permissive"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_secret_file(&link).is_err());
        assert!(read_secret_file(&t.path().join("missing")).is_err());
    }

    #[test]
    fn owned_private_dir_rules() {
        let t = TempDir::new();
        let d = t.path().join("a/b");
        ensure_owned_private_dir(&d).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        ensure_owned_private_dir(&d).unwrap();
        // foreign mode: error, no silent chmod
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_owned_private_dir(&d).is_err());
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // symlink: error
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert!(ensure_owned_private_dir(&link).is_err());
        // file instead of directory
        let f = t.path().join("file");
        std::fs::write(&f, "x").unwrap();
        assert!(ensure_owned_private_dir(&f).is_err());
    }

    #[test]
    fn state_file_rules() {
        let t = TempDir::new();
        let p = t.path().join("entries.json");
        assert_eq!(read_state_file(&p, 100).unwrap(), None);
        std::fs::write(&p, b"abc").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_state_file(&p, 100).unwrap().unwrap(), b"abc");
        assert!(read_state_file(&p, 2).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_state_file(&p, 100).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_state_file(&link, 100).is_err());
    }

    #[test]
    fn exec_path_rules() {
        let t = TempDir::new();
        let p = t.path().join("pfctl");
        std::fs::write(&p, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_exec_path(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_exec_path(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(check_exec_path(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        // world-writable parent directory without sticky bit
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_exec_path(&p).is_err());
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        check_exec_path(&p).unwrap();
        assert!(check_exec_path(&t.path().join("missing")).is_err());
    }

    #[test]
    fn trusted_file_rules() {
        let t = TempDir::new();
        let p = t.path().join("key");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_trusted_file(&p).unwrap(), b"x");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_trusted_file(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_trusted_file(&link).is_err());
        std::fs::write(&p, vec![0u8; usize::try_from(MAX_TRUST_FILE).unwrap() + 1]).unwrap();
        assert!(read_trusted_file(&p).is_err());
    }
}
