//! Liste von Wegwerf-Domains (Datei, eine Domain je Zeile, `#` leitet einen Kommentar ein).
//! Eine gelistete Domain deckt auch alle Subdomains ab. Die Datei wird beim Start gelesen
//! (Fehlen oder Fehler: Startfehler) und bei Aenderung neu geladen; ein fehlerhafter
//! Neuladeversuch behaelt die bisherige Liste.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::SystemTime;

use crate::error::MasterError;

/// Groesste akzeptierte Datei (geprueft beim Lesen am offenen Handle).
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

type Stamp = (SystemTime, u64);

/// Pflegbare Liste von Wegwerf-Domains.
pub struct DisposableDomains {
    path: Option<PathBuf>,
    set: RwLock<Arc<HashSet<String>>>,
    stamp: Mutex<Option<Stamp>>,
}

impl std::fmt::Debug for DisposableDomains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisposableDomains")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

fn parse(text: &str) -> Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        let entry = entry.trim_start_matches("*.").trim_start_matches('.');
        let ascii = idna::domain_to_ascii(entry.strip_suffix('.').unwrap_or(entry))
            .map_err(|_| format!("line {}: not a domain", n + 1))?;
        if ascii.is_empty() || ascii.len() > 253 || ascii.contains(char::is_whitespace) {
            return Err(format!("line {}: not a domain", n + 1));
        }
        set.insert(ascii);
    }
    Ok(set)
}

fn stamp_of(path: &Path) -> Result<Stamp, std::io::Error> {
    let m = std::fs::metadata(path)?;
    Ok((m.modified()?, m.len()))
}

fn load(path: &Path) -> Result<(HashSet<String>, Stamp), String> {
    let stamp = stamp_of(path).map_err(|e| e.to_string())?;
    let text = crate::util::read_regular_file_to_string(path, MAX_FILE_BYTES)
        .map_err(|e| e.to_string())?;
    Ok((parse(&text)?, stamp))
}

impl DisposableDomains {
    /// Liste ohne Datei (leer).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            path: None,
            set: RwLock::new(Arc::new(HashSet::new())),
            stamp: Mutex::new(None),
        }
    }

    /// Liest die Datei; Fehlen oder ein ungueltiger Eintrag ist ein Fehler.
    pub fn from_file(path: &Path) -> Result<Self, MasterError> {
        let (set, stamp) = load(path).map_err(|e| {
            MasterError::Invalid(format!(
                "access.portal.disposable_domains_file {}: {e}",
                path.display()
            ))
        })?;
        Ok(Self {
            path: Some(path.to_owned()),
            set: RwLock::new(Arc::new(set)),
            stamp: Mutex::new(Some(stamp)),
        })
    }

    /// Zahl der Eintraege.
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    /// Ist die Liste leer?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn snapshot(&self) -> Arc<HashSet<String>> {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Steht die Domain (ASCII, klein) oder eine ihrer uebergeordneten Domains auf der Liste?
    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        let set = self.snapshot();
        if set.is_empty() {
            return false;
        }
        let mut rest = domain;
        loop {
            if set.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }

    /// Laedt die Datei neu, wenn sie sich geaendert hat; liefert `true` bei einem Neuladen.
    /// Ein Fehler behaelt die bisherige Liste.
    pub fn reload_if_changed(&self) -> bool {
        let Some(path) = &self.path else { return false };
        let Ok(now) = stamp_of(path) else {
            tracing::warn!("portal: disposable domain list is not readable; keeping the old one");
            return false;
        };
        if *self.stamp.lock().unwrap_or_else(PoisonError::into_inner) == Some(now) {
            return false;
        }
        match load(path) {
            Ok((set, stamp)) => {
                *self.set.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(set);
                *self.stamp.lock().unwrap_or_else(PoisonError::into_inner) = Some(stamp);
                tracing::info!("portal: disposable domain list reloaded");
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "portal: invalid disposable domain list; keeping the old one");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_cover_subdomains_and_comments_are_ignored() {
        let set =
            parse("# Beispiel\nMailinator.com  # inline\n\n*.Wegwerf.example.\n.tk\n").unwrap();
        assert!(set.contains("mailinator.com") && set.contains("wegwerf.example"));
        assert!(set.contains("tk"));
        let d = DisposableDomains {
            path: None,
            set: RwLock::new(Arc::new(set)),
            stamp: Mutex::new(None),
        };
        assert!(d.contains("mailinator.com"));
        assert!(d.contains("a.b.mailinator.com"));
        assert!(d.contains("x.tk"));
        assert!(!d.contains("notmailinator.com"));
        assert!(!d.contains("example.com"));
        assert!(!DisposableDomains::empty().contains("mailinator.com"));
        assert!(parse("bad domain\n").is_err());
    }

    #[test]
    fn a_missing_file_is_an_error() {
        assert!(DisposableDomains::from_file(Path::new("/nonexistent/swb-disposable")).is_err());
    }
}
