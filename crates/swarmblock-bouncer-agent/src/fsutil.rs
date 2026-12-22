//! Filesystem helpers only the agent uses: trust files, state files and executables.
//! Private directories, atomic writes and secret files live in `swarmblock_core::fsutil`.
//! The permission checks apply on Unix; under Windows the ACLs of the installation
//! determine access (see README).

use std::io::Read;
use std::path::Path;

use swarmblock_core::fsutil::{check_meta, open_nofollow, read_limited, TRUST_FORBIDDEN};

use crate::error::{AgentError, Result};

/// Upper limit for key/CA files.
pub const MAX_TRUST_FILE: u64 = 256 * 1024;

/// Checks a program started by the privileged process (owner root or own user,
/// not group/world-writable, parent directories not world-writable).
/// Under Windows without check.
#[cfg(unix)]
pub fn check_exec_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let bad = |m: String| AgentError::Config(format!("program {}: {m}", path.display()));
    let real = std::fs::canonicalize(path).map_err(|e| bad(format!("cannot be resolved: {e}")))?;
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

/// Under Windows without check.
#[cfg(not(unix))]
pub fn check_exec_path(_path: &Path) -> Result<()> {
    Ok(())
}

/// Reads a state file of the privileged process: no symlink
/// (`O_NOFOLLOW`), regular file, owner root or own user,
/// not group/world-writable, at most `max` bytes. `Ok(None)` if the
/// file is missing.
pub fn read_state_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    match open_nofollow(path) {
        Ok(mut file) => {
            check_meta(
                &file,
                path,
                TRUST_FORBIDDEN,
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

/// Reads a public but integrity-critical file (master key,
/// pinned CA): no symlink, regular file, owner root or own
/// user, not writable for group/others.
pub fn read_trusted_file(path: &Path) -> Result<Vec<u8>> {
    read_limited(
        path,
        MAX_TRUST_FILE,
        TRUST_FORBIDDEN,
        "must not be writable by group or others",
    )
    .map_err(AgentError::from)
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
