//! Dateisystem-Helfer: private Verzeichnisse, atomares Schreiben, Secret-Dateien.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::OFlags;

use crate::error::{BouncerError, Result};

/// Obergrenze für Secret-Dateien (Token, Zugangsdaten).
const MAX_SECRET_FILE: u64 = 64 * 1024;

/// Legt `path` (rekursiv) an und setzt die Rechte des Verzeichnisses auf 0700.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Schreibt `data` atomar (temporäre Datei im selben Verzeichnis, `fsync`,
/// `rename`); die Datei erhält die Rechte `mode`.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().ok_or_else(|| {
        BouncerError::Config(format!("{} has no parent directory", path.display()))
    })?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BouncerError::Config(format!("{} has no file name", path.display())))?;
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

/// Führt `f` unter einer exklusiven Dateisperre (`flock`) auf `lock_path` aus
/// (Schutz von Lesen-Ändern-Schreiben zwischen Daemon und CLI). Die Sperrdatei
/// wird bei Bedarf mit 0600 angelegt.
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

/// Änderungs-Signatur einer Datei (Änderungszeit, Länge, Inode); `None`, wenn
/// die Datei fehlt. Eine atomare Ersetzung ändert den Inode.
#[must_use]
pub fn file_signature(path: &Path) -> Option<(i64, i64, u64, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.mtime(), m.mtime_nsec(), m.len(), m.ino()))
}

/// `fsync` auf das Verzeichnis, damit Umbenennungen und Löschungen dauerhaft sind.
pub fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn o_nofollow() -> i32 {
    i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or(0)
}

/// Liest eine Secret-Datei (API-Token, Zugangsdaten, Pull-Tokens): kein
/// Symlink, reguläre Datei, Eigentümer root oder eigener Benutzer, keine Rechte
/// für Gruppe/Andere (höchstens 0600), UTF-8, höchstens 64 KiB.
pub fn read_secret_file(path: &Path) -> Result<String> {
    let bad = |m: String| BouncerError::Config(format!("secret file {}: {m}", path.display()));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(o_nofollow())
        .open(path)
        .map_err(|e| bad(format!("cannot open (symlinks are refused): {e}")))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(bad("not a regular file".into()));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(bad(format!("owned by uid {}", meta.uid())));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(bad(format!(
            "mode {:o} grants access to group or others (use 0600)",
            meta.mode() & 0o7777
        )));
    }
    let mut data = Vec::new();
    (&mut file)
        .take(MAX_SECRET_FILE + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SECRET_FILE {
        return Err(bad(format!("larger than {MAX_SECRET_FILE} bytes")));
    }
    String::from_utf8(data).map_err(|_| bad("not valid UTF-8".into()))
}

/// Temporäres Verzeichnis für Tests.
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn private_dir_is_0700() {
        let t = TempDir::new();
        let d = t.path().join("a").join("b");
        ensure_private_dir(&d).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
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
            .contains("0600"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_secret_file(&link).is_err());
        assert!(read_secret_file(&t.path().join("missing")).is_err());
    }
}
