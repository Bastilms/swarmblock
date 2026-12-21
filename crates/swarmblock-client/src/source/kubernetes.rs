//! Kubernetes-Pod-Logs vom Node-Dateisystem (keine API-Server-Abhängigkeit).
//!
//! Die Container-Runtime legt die Logs unter
//! `<base>/<namespace>_<pod>_<uid>/<container>/<n>.log` im CRI-Format ab
//! (`<n>` ist der Neustartzähler des Containers). Gelesen werden nur Pods, auf
//! die ein konfigurierter Selektor passt (exakter Namespace und Container,
//! Podname exakt oder als Präfix mit `*`; kein „alle“). Das Verzeichnis wird
//! regelmäßig neu durchsucht: neue Pods und Container-Neustarts (neue
//! `<n>.log`) werden automatisch verfolgt, verschwundene Pods beendet.
//!
//! * Obergrenzen: je Selektor höchstens `max_files_per_selector` (Standard 64)
//!   Dateien, zusätzlich global [`MAX_TAILERS`]. Bevorzugt werden die zuletzt
//!   geänderten Dateien (mtime); überzählige werden ignoriert, gezählt und in
//!   einer gedrosselten Warnung gemeldet. **Sicherheitshinweis:** Präfix-
//!   Selektoren (`web-*`) passen auf jeden Pod, den jemand im Namespace
//!   anlegen kann. Wer dort schreiben darf, kann passende Pods erzeugen, deren
//!   Logs mitgelesen werden (Log-Injektion, Verdrängung legitimer Logs). Die
//!   Grenzen mildern das nur; in Namespaces mit fremden Schreibrechten daher
//!   exakte Podnamen verwenden (kein `*`).
//! * Gelesen wird mit dem Datei-Tailer ([`FileTailer`]): Rotation und
//!   Truncate-Erkennung, `O_NOFOLLOW` (keine Symlink-Logdateien), nur
//!   reguläre Dateien, persistente Offsets. Pod-/Container-Verzeichnisse, die
//!   Symlinks sind, werden übersprungen.
//! * Die Vertrauensstufe ist immer [`SourceTrust::Container`]: der Inhalt
//!   stammt vom Container, also keine lokale Sofortsperre.
//! * Die Quellkennung ist `k8s:<source_name>` (eigene Szenario-Quellart,
//!   siehe `config::PodSelector`). Pro Datei werden die zwei höchsten
//!   `<n>.log` gelesen (aktueller und vorheriger Lauf eines Containers, damit
//!   die letzten Zeilen vor einem Absturz nicht verloren gehen).
//! * Dateien, die nach dem ersten Durchlauf entstehen, werden ab Anfang
//!   gelesen; beim ersten Durchlauf ohne gespeicherten Offset ab Ende.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use super::file::{FileTailer, FileTailerConfig};
use super::{LogLine, SourceTrust};
use crate::config::{KubernetesSection, PodSelector};
use crate::error::Result;
use crate::state::OffsetStore;

const SCAN_INTERVAL: Duration = Duration::from_secs(5);
/// Anzahl gleichzeitig gelesener `<n>.log` je Container.
const FILES_PER_CONTAINER: usize = 2;
/// Höchstzahl gleichzeitiger Tailer (Schutz vor Dateiflut).
pub const MAX_TAILERS: usize = 256;
/// Mindestabstand der Warnungen über ignorierte Dateien.
const OVERFLOW_WARN_INTERVAL: Duration = Duration::from_secs(60);
/// Abstand der Offset-Bereinigung.
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
/// Offsets von Pod-Logdateien, die so lange fehlen, werden gelöscht.
const OFFSET_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Kubernetes-Name (DNS-1123): `[a-z0-9]([a-z0-9.-]*[a-z0-9])?`, bis 253 Zeichen.
#[must_use]
pub fn valid_k8s_name(s: &str) -> bool {
    let b = s.as_bytes();
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 253
        && edge(b[0])
        && edge(b[b.len() - 1])
        && b.iter().all(|c| edge(*c) || matches!(c, b'.' | b'-'))
}

/// Podname-Muster: exakt oder Präfix mit abschließendem `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodPattern {
    /// Exakter Name.
    Exact(String),
    /// Präfix (mindestens ein Zeichen).
    Prefix(String),
}

impl PodPattern {
    /// Parst das Muster; `None` bei ungültigem Namen oder Wildcard-Missbrauch.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.strip_suffix('*') {
            Some(prefix) => {
                let b = prefix.as_bytes();
                let ok = !b.is_empty()
                    && b.len() <= 252
                    && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                    && b.iter().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-')
                    });
                ok.then(|| Self::Prefix(prefix.to_owned()))
            }
            None => valid_k8s_name(s).then(|| Self::Exact(s.to_owned())),
        }
    }

    /// Ob `pod` zum Muster passt.
    #[must_use]
    pub fn matches(&self, pod: &str) -> bool {
        match self {
            Self::Exact(n) => n == pod,
            Self::Prefix(p) => pod.starts_with(p.as_str()),
        }
    }
}

/// Zerlegt `<namespace>_<pod>_<uid>` (Kubernetes-Namen enthalten kein `_`).
fn split_pod_dir(name: &str) -> Option<(&str, &str, &str)> {
    let mut it = name.split('_');
    let (ns, pod, uid) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !valid_k8s_name(ns) || !valid_k8s_name(pod) {
        return None;
    }
    let uid_ok = !uid.is_empty()
        && uid.len() <= 64
        && uid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-');
    uid_ok.then_some((ns, pod, uid))
}

/// `<n>.log` mit Dezimalzahl `<n>`.
fn restart_number(file_name: &str) -> Option<u32> {
    let n = file_name.strip_suffix(".log")?;
    if n.is_empty() || n.len() > 9 || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

#[derive(Clone)]
struct Selector {
    namespace: String,
    pod: PodPattern,
    container: String,
    source_name: String,
}

fn selectors(pods: &[PodSelector]) -> Vec<Selector> {
    pods.iter()
        .filter_map(|p| {
            Some(Selector {
                namespace: p.namespace.clone(),
                pod: PodPattern::parse(&p.pod)?,
                container: p.container.clone(),
                source_name: p.effective_source_name().to_owned(),
            })
        })
        .collect()
}

/// Eine zu lesende Logdatei.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Absoluter Pfad.
    pub path: PathBuf,
    /// Logischer Quellname.
    pub source_name: String,
}

fn is_real_dir(entry: &std::fs::DirEntry) -> bool {
    // `DirEntry::file_type` folgt keinen Symlinks.
    entry.file_type().is_ok_and(|t| t.is_dir())
}

/// Ergebnis eines Durchlaufs über das Pod-Log-Verzeichnis.
#[derive(Debug, Default)]
struct Scan {
    /// Zu lesende Dateien, die zuletzt geänderten zuerst.
    targets: Vec<Target>,
    /// Wegen `max_files_per_selector` ignorierte Dateien.
    over_selector_limit: u64,
}

fn mtime(path: &Path) -> SystemTime {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Durchsucht `base` nach Logdateien, auf die ein Selektor passt; je Selektor
/// höchstens `max_per_selector` (die zuletzt geänderten).
fn scan(base: &Path, sels: &[Selector], max_per_selector: usize) -> Scan {
    let mut per_sel: Vec<Vec<(SystemTime, Target)>> = vec![Vec::new(); sels.len()];
    let Ok(pods) = std::fs::read_dir(base) else {
        return Scan::default();
    };
    for pod_entry in pods.flatten() {
        if !is_real_dir(&pod_entry) {
            continue;
        }
        let name = pod_entry.file_name();
        let Some((ns, pod, _uid)) = name.to_str().and_then(split_pod_dir) else {
            continue;
        };
        for (si, sel) in sels
            .iter()
            .enumerate()
            .filter(|(_, s)| s.namespace == ns && s.pod.matches(pod))
        {
            let cdir = pod_entry.path().join(&sel.container);
            let Ok(meta) = std::fs::symlink_metadata(&cdir) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let Ok(files) = std::fs::read_dir(&cdir) else {
                continue;
            };
            let mut nums: Vec<u32> = files
                .flatten()
                .filter_map(|f| f.file_name().to_str().and_then(restart_number))
                .collect();
            nums.sort_unstable_by(|a, b| b.cmp(a));
            for n in nums.into_iter().take(FILES_PER_CONTAINER) {
                let path = cdir.join(format!("{n}.log"));
                per_sel[si].push((
                    mtime(&path),
                    Target {
                        path,
                        source_name: sel.source_name.clone(),
                    },
                ));
            }
        }
    }
    let mut over_selector_limit = 0u64;
    let mut all: Vec<(SystemTime, Target)> = Vec::new();
    for mut files in per_sel {
        files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.path.cmp(&b.1.path)));
        over_selector_limit += files.len().saturating_sub(max_per_selector) as u64;
        files.truncate(max_per_selector);
        all.extend(files);
    }
    all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.path.cmp(&b.1.path)));
    let mut seen = HashSet::new();
    let targets = all
        .into_iter()
        .filter(|(_, t)| seen.insert(t.path.clone()))
        .map(|(_, t)| t)
        .collect();
    Scan {
        targets,
        over_selector_limit,
    }
}

/// Zählt ignorierte Dateien und drosselt die Warnung darüber.
#[derive(Debug, Default)]
struct OverflowReport {
    /// Durchläufe, in denen Dateien wegen einer Obergrenze ignoriert wurden.
    scans_with_overflow: u64,
    last_warn: Option<std::time::Instant>,
}

impl OverflowReport {
    /// Verbucht einen Durchlauf; `true`, wenn jetzt gewarnt werden soll.
    fn record(&mut self, over_selector: u64, over_global: u64, now: std::time::Instant) -> bool {
        if over_selector == 0 && over_global == 0 {
            return false;
        }
        self.scans_with_overflow += 1;
        if self
            .last_warn
            .is_some_and(|t| now.duration_since(t) < OVERFLOW_WARN_INTERVAL)
        {
            return false;
        }
        self.last_warn = Some(now);
        true
    }
}

/// Löscht Offsets von Pod-Logdateien unterhalb von `base`, die nicht mehr
/// existieren und seit mindestens `max_age` nicht aktualisiert wurden. Nur
/// Schlüssel der Form `file:<base>/<ns>_<pod>_<uid>/<container>/<n>.log`
/// werden berücksichtigt; alle anderen Schlüssel bleiben unberührt.
async fn prune_offsets<S: OffsetStore>(
    store: &S,
    base: &Path,
    now_unix: i64,
    max_age: Duration,
) -> Result<usize> {
    let dir_prefix = base.join("");
    let prefix = format!("file:{}", dir_prefix.display());
    let max_age = i64::try_from(max_age.as_secs()).unwrap_or(i64::MAX);
    let mut removed = 0;
    for (key, updated_at) in store.list_offsets(&prefix).await? {
        let Some(rel) = key.strip_prefix(&prefix) else {
            continue;
        };
        let parts: Vec<&str> = rel.split('/').collect();
        let [pod_dir, _container, file] = parts[..] else {
            continue;
        };
        if split_pod_dir(pod_dir).is_none() || restart_number(file).is_none() {
            continue;
        }
        if now_unix.saturating_sub(updated_at) < max_age {
            continue;
        }
        let path = dir_prefix.join(rel);
        if tokio::fs::symlink_metadata(&path).await.is_ok() {
            continue;
        }
        store.delete_offset(&key).await?;
        removed += 1;
    }
    Ok(removed)
}

struct Running {
    stop: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

/// Liest die konfigurierten Pod-Logs bis `shutdown` oder bis `tx` geschlossen
/// ist.
pub async fn run<S: OffsetStore>(
    cfg: KubernetesSection,
    store: Arc<S>,
    tx: mpsc::Sender<LogLine>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    run_with_interval(cfg, store, tx, shutdown, SCAN_INTERVAL).await
}

pub(crate) async fn run_with_interval<S: OffsetStore>(
    cfg: KubernetesSection,
    store: Arc<S>,
    tx: mpsc::Sender<LogLine>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) -> Result<()> {
    let sels = Arc::new(selectors(&cfg.pods));
    let max_per_selector = cfg.max_files_per_selector.clamp(1, MAX_TAILERS);
    let max_line_age = Duration::from_secs(cfg.max_line_age_secs);
    let mut overflow = OverflowReport::default();
    let mut running: HashMap<PathBuf, Running> = HashMap::new();
    let mut first = true;
    let mut last_prune: Option<tokio::time::Instant> = None;
    loop {
        if last_prune.is_none_or(|t| t.elapsed() >= PRUNE_INTERVAL) {
            last_prune = Some(tokio::time::Instant::now());
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            match prune_offsets(&*store, &cfg.base_path, now, OFFSET_MAX_AGE).await {
                Ok(0) => {}
                Ok(n) => info!(removed = n, "pruned offsets of vanished pod logs"),
                Err(e) => warn!("offset pruning failed: {e}"),
            }
        }
        let base = cfg.base_path.clone();
        let sels_task = sels.clone();
        // Verzeichnisse lesen blockiert kurz; nicht im Executor-Thread.
        let scanned =
            tokio::task::spawn_blocking(move || scan(&base, &sels_task, max_per_selector))
                .await
                .unwrap_or_default();
        let over_selector = scanned.over_selector_limit;
        let found = scanned.targets;
        let wanted: BTreeMap<&PathBuf, &Target> = found.iter().map(|t| (&t.path, t)).collect();
        // Beendete oder nicht mehr gewünschte Tailer entfernen.
        let gone: Vec<PathBuf> = running
            .iter()
            .filter(|(p, r)| !wanted.contains_key(p) || r.handle.is_finished())
            .map(|(p, _)| p.clone())
            .collect();
        for p in gone {
            if let Some(r) = running.remove(&p) {
                let _ = r.stop.send(true);
                if r.handle.is_finished() && wanted.contains_key(&p) {
                    // Empfänger weg: Daemon beendet sich.
                    return Ok(());
                }
                info!(path = %p.display(), "pod log no longer followed");
            }
        }
        let mut over_global = 0u64;
        for t in &found {
            if running.contains_key(&t.path) {
                continue;
            }
            if running.len() >= MAX_TAILERS {
                over_global += 1;
                continue;
            }
            let mut fc = FileTailerConfig::new(t.path.clone());
            fc.source_id = Some(format!("k8s:{}", t.source_name));
            fc.trust = Some(SourceTrust::Container);
            fc.cri = true;
            fc.from_start = !first;
            fc.max_line_age = max_line_age;
            let tailer = FileTailer::new(fc, store.clone());
            let (stop, stop_rx) = watch::channel(false);
            let tx = tx.clone();
            let handle = tokio::spawn(async move { tailer.run(tx, stop_rx).await });
            info!(path = %t.path.display(), "following pod log");
            running.insert(t.path.clone(), Running { stop, handle });
        }
        first = false;
        if overflow.record(over_selector, over_global, std::time::Instant::now()) {
            warn!(
                ignored_by_selector_limit = over_selector,
                ignored_by_global_limit = over_global,
                scans_with_overflow = overflow.scans_with_overflow,
                max_files_per_selector = max_per_selector,
                "pod log files ignored (limits reached); an attacker with write access to a \
                 selected namespace could be crowding out legitimate pods: use exact pod names"
            );
        }
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(interval) => {}
        }
    }
    for r in running.values() {
        let _ = r.stop.send(true);
    }
    for (_, r) in running {
        let _ = r.handle.await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Store;
    use crate::testutil::TempDir;
    use std::io::Write;

    /// Aktueller Zeitstempel im CRI-Format (Zeilen werden nach Alter gefiltert).
    fn ts_now() -> String {
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    }

    fn pod_sel(ns: &str, pod: &str, ctr: &str, src: Option<&str>) -> PodSelector {
        PodSelector {
            namespace: ns.into(),
            pod: pod.into(),
            container: ctr.into(),
            source_name: src.map(Into::into),
        }
    }

    fn mk(base: &Path, dir: &str, ctr: &str, file: &str, content: &str) -> PathBuf {
        let d = base.join(dir).join(ctr);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(file);
        std::fs::write(&p, content).unwrap();
        p
    }

    fn append(p: &Path, s: &str) {
        let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    fn cri(stream: &str, tag: &str, msg: &str) -> String {
        format!("{} {stream} {tag} {msg}\n", ts_now())
    }

    #[test]
    fn name_and_pattern_validation() {
        assert!(valid_k8s_name("prod-1"));
        assert!(valid_k8s_name("a.b"));
        for bad in ["", "-a", "a-", "A", "a_b", "a/b", "..", &"a".repeat(254)] {
            assert!(!valid_k8s_name(bad), "{bad}");
        }
        assert_eq!(
            PodPattern::parse("web-*"),
            Some(PodPattern::Prefix("web-".into()))
        );
        assert_eq!(
            PodPattern::parse("web"),
            Some(PodPattern::Exact("web".into()))
        );
        for bad in ["*", "", "*web", "we*b", "web-**", "WEB*", "a/b*"] {
            assert!(PodPattern::parse(bad).is_none(), "{bad}");
        }
        assert!(PodPattern::parse("web-*").unwrap().matches("web-5d8f-x"));
        assert!(!PodPattern::parse("web-*").unwrap().matches("api-1"));
        assert!(!PodPattern::parse("web").unwrap().matches("web-1"));
    }

    #[test]
    fn pod_dir_and_file_names() {
        assert_eq!(
            split_pod_dir("prod_web-1_0a1b2c3d-1111-2222-3333-444455556666"),
            Some(("prod", "web-1", "0a1b2c3d-1111-2222-3333-444455556666"))
        );
        for bad in [
            "prod_web",
            "a_b_c_d",
            "prod_web_zz",
            "Prod_web_ab",
            "_b_ab",
            "a__ab",
        ] {
            assert!(split_pod_dir(bad).is_none(), "{bad}");
        }
        assert_eq!(restart_number("0.log"), Some(0));
        assert_eq!(restart_number("12.log"), Some(12));
        for bad in [
            ".log",
            "0.log.20240101-000000",
            "0.log.gz",
            "a.log",
            "-1.log",
            "0log",
        ] {
            assert!(restart_number(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn scan_selects_only_configured_pods_and_newest_files() {
        let t = TempDir::new();
        let b = t.path();
        let uid = "0a1b2c3d-1111-2222-3333-444455556666";
        let want = mk(b, &format!("prod_web-1_{uid}"), "nginx", "2.log", "");
        mk(b, &format!("prod_web-1_{uid}"), "nginx", "1.log", "");
        mk(b, &format!("prod_web-1_{uid}"), "nginx", "0.log", "");
        mk(
            b,
            &format!("prod_web-1_{uid}"),
            "nginx",
            "2.log.20240101-000000",
            "",
        );
        mk(b, &format!("prod_web-1_{uid}"), "sidecar", "0.log", "");
        mk(b, &format!("prod_api-1_{uid}"), "nginx", "0.log", "");
        mk(b, &format!("dev_web-1_{uid}"), "nginx", "0.log", "");
        mk(b, "garbage", "nginx", "0.log", "");
        let sels = selectors(&[pod_sel("prod", "web-*", "nginx", Some("web"))]);
        let found = scan(b, &sels, 64).targets;
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|f| f.path == want));
        assert!(found.iter().all(|f| f.source_name == "web"));
        assert!(found
            .iter()
            .all(|f| !f.path.to_string_lossy().contains("0.log")
                || f.path.to_string_lossy().ends_with("1.log")
                || f.path.to_string_lossy().ends_with("2.log")));
        // Kein Selektor, keine Treffer.
        assert!(scan(b, &[], 64).targets.is_empty());
    }

    fn set_mtime(p: &Path, secs_ago: u64) {
        let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(secs_ago))
            .unwrap();
    }

    #[test]
    fn scan_limits_files_per_selector_and_prefers_newest() {
        let t = TempDir::new();
        let b = t.path();
        // 10 Pods mit Präfix `web-`, mtime aufsteigend neuer mit der Nummer;
        // `api-1` gehört zu einem anderen Selektor.
        for i in 0..10u64 {
            let p = mk(b, &format!("prod_web-{i}_0a1b"), "nginx", "0.log", "");
            set_mtime(&p, 1000 - i * 10);
        }
        let api = mk(b, "prod_api-1_0a1b", "nginx", "0.log", "");
        set_mtime(&api, 5000);
        let sels = selectors(&[
            pod_sel("prod", "web-*", "nginx", Some("web")),
            pod_sel("prod", "api-1", "nginx", Some("api")),
        ]);
        let r = scan(b, &sels, 3);
        assert_eq!(r.over_selector_limit, 7);
        let web: Vec<String> = r
            .targets
            .iter()
            .filter(|t| t.source_name == "web")
            .map(|t| t.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(web.len(), 3);
        // Die drei zuletzt geänderten (web-9, web-8, web-7), neueste zuerst.
        for (path, i) in web.iter().zip([9, 8, 7]) {
            assert!(path.contains(&format!("prod_web-{i}_")), "{path}");
        }
        // Der Selektor `api` wird von den vielen `web-*`-Pods nicht verdrängt.
        assert!(r.targets.iter().any(|t| t.path == api));
        assert_eq!(r.targets.len(), 4);
        // Ohne Überschreitung nichts gezählt.
        assert_eq!(scan(b, &sels, 64).over_selector_limit, 0);
    }

    #[test]
    fn overflow_warning_is_throttled_and_counted() {
        let mut r = OverflowReport::default();
        let t0 = std::time::Instant::now();
        // Keine Überschreitung: weder Zähler noch Warnung.
        assert!(!r.record(0, 0, t0));
        assert_eq!(r.scans_with_overflow, 0);
        assert!(r.record(3, 0, t0));
        assert!(!r.record(3, 0, t0 + Duration::from_secs(5)));
        assert!(!r.record(0, 2, t0 + Duration::from_secs(30)));
        assert_eq!(r.scans_with_overflow, 3);
        assert!(r.record(1, 0, t0 + OVERFLOW_WARN_INTERVAL));
    }

    #[test]
    fn scan_skips_symlinked_directories() {
        let t = TempDir::new();
        let b = t.path();
        let uid = "0a1b2c3d";
        let elsewhere = t.path().join("elsewhere");
        mk(&elsewhere, "x", "nginx", "0.log", "");
        // Pod-Verzeichnis als Symlink.
        std::os::unix::fs::symlink(elsewhere.join("x"), b.join(format!("prod_web-1_{uid}")))
            .unwrap();
        // Container-Verzeichnis als Symlink.
        let pd = b.join(format!("prod_web-2_{uid}"));
        std::fs::create_dir_all(&pd).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("x").join("nginx"), pd.join("nginx")).unwrap();
        let sels = selectors(&[pod_sel("prod", "web-*", "nginx", None)]);
        assert!(scan(b, &sels, 64).targets.is_empty());
    }

    #[tokio::test]
    async fn prunes_only_old_offsets_of_missing_pod_logs() {
        use crate::state::OffsetRecord;
        let t = TempDir::new();
        let base = t.path().join("pods");
        std::fs::create_dir_all(&base).unwrap();
        let live = mk(&base, "prod_web-1_0a1b-2", "nginx", "0.log", "x");
        let store = Store::open_in_memory().await.unwrap();
        let rec = OffsetRecord {
            inode: 1,
            offset: 2,
            cursor: None,
        };
        let gone = format!("file:{}/prod_web-9_0a1b-3/nginx/0.log", base.display());
        let live_key = format!("file:{}", live.display());
        let other = "file:/var/log/auth.log";
        let nonk8s = format!("file:{}/notes.log", base.display());
        for k in [
            gone.as_str(),
            live_key.as_str(),
            other,
            "journald:sshd",
            nonk8s.as_str(),
        ] {
            store.save_offset(k, &rec).await.unwrap();
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let week = Duration::from_secs(7 * 24 * 3600);
        // Frisch aktualisiert: nichts wird gelöscht.
        assert_eq!(prune_offsets(&store, &base, now, week).await.unwrap(), 0);
        // Acht Tage später: nur der Schlüssel der fehlenden Pod-Datei.
        let later = now + 8 * 24 * 3600;
        assert_eq!(prune_offsets(&store, &base, later, week).await.unwrap(), 1);
        assert!(store.load_offset(&gone).await.unwrap().is_none());
        for k in [live_key.as_str(), other, "journald:sshd", nonk8s.as_str()] {
            assert!(store.load_offset(k).await.unwrap().is_some(), "{k}");
        }
    }

    #[tokio::test]
    async fn follows_new_pods_and_restarts_with_container_trust() {
        let t = TempDir::new();
        let base = t.path().join("pods");
        std::fs::create_dir_all(&base).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let uid = "0a1b2c3d-1111";
        let dir = format!("prod_web-1_{uid}");
        // Vorhandene Datei: alter Inhalt wird nicht wiedergegeben.
        let first = mk(
            &base,
            &dir,
            "nginx",
            "0.log",
            &cri("stdout", "F", "old line"),
        );
        let cfg = KubernetesSection {
            base_path: base.clone(),
            pods: vec![pod_sel("prod", "web-*", "nginx", Some("nginx"))],
            max_files_per_selector: 64,
            max_line_age_secs: 600,
        };
        let (tx, mut rx) = mpsc::channel(64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run_with_interval(
            cfg,
            store,
            tx,
            stop_rx,
            Duration::from_millis(50),
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        append(&first, &cri("stdout", "P", "Failed pass"));
        append(&first, &cri("stderr", "F", "other stream"));
        append(&first, &cri("stdout", "F", "word for root"));
        // Neuer Pod nach dem Start: ab Anfang gelesen.
        mk(
            &base,
            &format!("prod_web-2_{uid}"),
            "nginx",
            "0.log",
            &cri("stdout", "F", "from new pod"),
        );
        // Container-Neustart: neue Datei 1.log.
        mk(
            &base,
            &dir,
            "nginx",
            "1.log",
            &cri("stdout", "F", "after restart"),
        );
        // Nicht ausgewählter Pod.
        mk(
            &base,
            &format!("prod_api-1_{uid}"),
            "nginx",
            "0.log",
            &cri("stdout", "F", "not selected"),
        );
        let mut got = Vec::new();
        for _ in 0..4 {
            let l = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            got.push(l);
        }
        let mut texts: Vec<&str> = got.iter().map(|l| l.text.as_str()).collect();
        texts.sort_unstable();
        assert_eq!(
            texts,
            [
                "Failed password for root",
                "after restart",
                "from new pod",
                "other stream"
            ]
        );
        for l in &got {
            assert_eq!(l.source_id, "k8s:nginx");
            assert_eq!(l.trust, SourceTrust::Container);
            assert!(!l.trust.allows_immediate_block());
            assert!(l.fields.as_ref().unwrap().contains_key("stream"));
        }
        assert!(rx.try_recv().is_err());
        stop_tx.send_replace(true);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rotation_of_a_pod_log_is_followed() {
        let t = TempDir::new();
        let base = t.path().join("pods");
        std::fs::create_dir_all(&base).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let dir = "prod_web-1_0a1b";
        let log = mk(&base, dir, "nginx", "0.log", "");
        let cfg = KubernetesSection {
            base_path: base.clone(),
            pods: vec![pod_sel("prod", "web-1", "nginx", None)],
            max_files_per_selector: 64,
            max_line_age_secs: 600,
        };
        let (tx, mut rx) = mpsc::channel(64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run_with_interval(
            cfg,
            store,
            tx,
            stop_rx,
            Duration::from_millis(50),
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        append(&log, &cri("stdout", "F", "before"));
        let l = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (l.source_id.as_str(), l.text.as_str()),
            ("k8s:nginx", "before")
        );
        // Rotation wie bei der Runtime: umbenennen, neue Datei anlegen.
        std::fs::rename(&log, log.with_extension("log.20240501-102030")).unwrap();
        std::fs::write(&log, cri("stdout", "F", "after rotation")).unwrap();
        let l = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l.text, "after rotation");
        stop_tx.send_replace(true);
        task.await.unwrap().unwrap();
    }
}
