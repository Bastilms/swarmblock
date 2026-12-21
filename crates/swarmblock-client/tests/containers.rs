//! Container-Quellen: Docker-Reader gegen einen Mock-Docker-API-Server auf einem
//! Unix-Socket (Multiplex-Rahmen wie beim echten Daemon), Daemon-Quelle,
//! Kubernetes-Pod-Logs und Ende-zu-Ende bis zum Signal.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use swarmblock_client::config::{KubernetesSection, PodSelector};
use swarmblock_client::detect::{Detector, DetectorConfig};
use swarmblock_client::docker_reader::{self, Match, ReaderConfig, Selector};
use swarmblock_client::ipc::{read_frame, write_frame};
use swarmblock_client::scenario::ScenarioSet;
use swarmblock_client::source::docker::{self, DockerSourceConfig, WireLine, MAX_FRAME};
use swarmblock_client::source::kubernetes;
use swarmblock_client::source::{LogLine, SourceTrust};
use swarmblock_client::state::Store;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;

fn euid() -> u32 {
    std::fs::metadata("/proc/self").map_or(0, |m| std::os::unix::fs::MetadataExt::uid(&m))
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("swb-ctr-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    /// Unterverzeichnis mit Modus 0750 (Anforderung an Socket-Verzeichnisse).
    fn private_dir(&self, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750)).unwrap();
        p
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Zeitstempel `now + offset_ms` im Docker-Format.
fn ts(offset_ms: i64) -> String {
    let t = OffsetDateTime::now_utc() + time::Duration::milliseconds(offset_ms);
    t.format(&Rfc3339).unwrap()
}

/// Docker-Multiplex-Rahmen (`1` = stdout, `2` = stderr).
fn mux(stream: u8, ts: &str, line: &str) -> Vec<u8> {
    let payload = format!("{ts} {line}\n").into_bytes();
    let mut f = vec![stream, 0, 0, 0];
    f.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    f.extend_from_slice(&payload);
    f
}

// ---------------------------------------------------------------------
// Mock-Docker-API
// ---------------------------------------------------------------------

#[derive(Default)]
struct Feed {
    frames: Mutex<VecDeque<Vec<u8>>>,
    notify: Notify,
    end: AtomicBool,
    sent: AtomicUsize,
}

impl Feed {
    fn push(&self, f: Vec<u8>) {
        self.frames.lock().unwrap().push_back(f);
        self.notify.notify_one();
    }
    /// Beendet den laufenden Log-Strom, sobald alle Rahmen gesendet sind.
    fn end_stream(&self) {
        self.end.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }
}

#[derive(Clone)]
struct MockContainer {
    id: String,
    name: String,
    labels: HashMap<String, String>,
}

#[derive(Default)]
struct MockState {
    running: Vec<MockContainer>,
    feeds: HashMap<String, Arc<Feed>>,
    /// `(container-id, query)` jeder Log-Anfrage.
    log_requests: Vec<(String, String)>,
    paths: Vec<String>,
}

/// `(id, name, labels)`.
type Running<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

struct MockDocker {
    path: PathBuf,
    state: Arc<Mutex<MockState>>,
    task: JoinHandle<()>,
}

impl Drop for MockDocker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockDocker {
    fn start(dir: &Path) -> Self {
        let path = dir.join("docker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let state = Arc::new(Mutex::new(MockState::default()));
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    return;
                };
                let st = st.clone();
                tokio::spawn(async move { serve(s, st).await });
            }
        });
        Self { path, state, task }
    }

    fn feed(&self, id: &str) -> Arc<Feed> {
        self.state
            .lock()
            .unwrap()
            .feeds
            .entry(id.to_owned())
            .or_default()
            .clone()
    }

    fn set_running(&self, list: &[Running]) {
        self.state.lock().unwrap().running = list
            .iter()
            .map(|(id, name, labels)| MockContainer {
                id: (*id).into(),
                name: (*name).into(),
                labels: labels
                    .iter()
                    .map(|(k, v)| ((*k).into(), (*v).into()))
                    .collect(),
            })
            .collect();
    }

    fn log_requests(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().log_requests.clone()
    }
}

async fn read_request(s: &mut UnixStream, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).into_owned();
            buf.drain(..i + 4);
            return Some(head);
        }
        let mut tmp = [0u8; 2048];
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn serve(mut s: UnixStream, st: Arc<Mutex<MockState>>) {
    let mut buf = Vec::new();
    while let Some(head) = read_request(&mut s, &mut buf).await {
        let target = head
            .lines()
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .unwrap_or("/")
            .to_owned();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        // Optionales Versionspräfix `/v1.xx`.
        let path = match path.strip_prefix("/v") {
            Some(r) => r
                .split_once('/')
                .map_or(path, |(_, rest)| &path[path.len() - rest.len() - 1..]),
            None => path,
        }
        .to_owned();
        st.lock().unwrap().paths.push(path.clone());
        if path == "/containers/json" {
            let body = {
                let st = st.lock().unwrap();
                let items: Vec<serde_json::Value> = st
                    .running
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "Id": c.id, "Names": [format!("/{}", c.name)],
                            "Labels": c.labels, "State": "running",
                        })
                    })
                    .collect();
                serde_json::to_vec(&items).unwrap()
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            if s.write_all(head.as_bytes()).await.is_err() || s.write_all(&body).await.is_err() {
                return;
            }
        } else if let Some(id) = path
            .strip_prefix("/containers/")
            .and_then(|r| r.strip_suffix("/logs"))
        {
            let feed = {
                let mut st = st.lock().unwrap();
                st.log_requests.push((id.to_owned(), query.to_owned()));
                st.feeds.entry(id.to_owned()).or_default().clone()
            };
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            loop {
                let frame = feed.frames.lock().unwrap().pop_front();
                if let Some(f) = frame {
                    let chunk = [format!("{:x}\r\n", f.len()).as_bytes(), &f, b"\r\n"].concat();
                    if s.write_all(&chunk).await.is_err() {
                        return;
                    }
                    feed.sent.fetch_add(1, Ordering::SeqCst);
                } else if feed.end.swap(false, Ordering::SeqCst) {
                    let _ = s.write_all(b"0\r\n\r\n").await;
                    break;
                } else {
                    feed.notify.notified().await;
                }
            }
        } else if path.starts_with("/containers/") && path.ends_with("/json") {
            let body = br#"{"Config":{"Tty":false}}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body).await;
        } else {
            let _ = s
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    }
}

// ---------------------------------------------------------------------
// Reader-Harness
// ---------------------------------------------------------------------

fn name_sel(name: &str, src: &str) -> Selector {
    Selector {
        kind: Match::Name(name.into()),
        source_name: src.into(),
    }
}

struct Reader {
    _dir: TempDir,
    mock: MockDocker,
    sock: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<swarmblock_client::Result<()>>,
}

impl Reader {
    async fn start(selectors: Vec<Selector>, peer_uid: u32) -> Self {
        // Hohes Limit: die Tests prüfen Zustellung, nicht die Ratenbegrenzung.
        Self::start_limited(selectors, peer_uid, 1_000_000).await
    }

    async fn start_limited(selectors: Vec<Selector>, peer_uid: u32, max_per_sec: u32) -> Self {
        let dir = TempDir::new();
        let mock_dir = dir.private_dir("docker");
        let sock_dir = dir.private_dir("run");
        let mock = MockDocker::start(&mock_dir);
        let sock = sock_dir.join("reader.sock");
        let cfg = ReaderConfig {
            docker_socket: mock.path.clone(),
            reader_socket: sock.clone(),
            peer_uid,
            selectors,
            scan_interval: Duration::from_millis(100),
            max_lines_per_sec_per_container: max_per_sec,
        };
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(docker_reader::run(cfg, async {
            let _ = rx.await;
        }));
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            _dir: dir,
            mock,
            sock,
            stop: Some(stop),
            task,
        }
    }

    async fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.sock).await.unwrap()
    }

    async fn shutdown(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.task.await.unwrap().unwrap();
        assert!(!self.sock.exists(), "reader socket is removed on shutdown");
    }
}

async fn next_wire(s: &mut UnixStream) -> WireLine {
    let body = tokio::time::timeout(Duration::from_secs(10), read_frame(s, MAX_FRAME))
        .await
        .expect("timeout waiting for a frame")
        .unwrap()
        .expect("reader closed the connection");
    serde_json::from_slice(&body).unwrap()
}

async fn collect_wire(s: &mut UnixStream, n: usize) -> Vec<WireLine> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(next_wire(s).await);
    }
    v
}

fn w(src: &str, ctr: &str, stream: &str, msg: &str) -> WireLine {
    WireLine {
        src: src.into(),
        ctr: ctr.into(),
        stream: stream.into(),
        msg: msg.into(),
        ts_ms: OffsetDateTime::now_utc().unix_timestamp() * 1000,
    }
}

/// Wie [`w`], aber mit dem Zeitstempel einer empfangenen Zeile (der Wert
/// hängt von der Uhr ab und wird getrennt geprüft).
fn without_ts(mut l: WireLine) -> WireLine {
    l.ts_ms = 0;
    l
}

// ---------------------------------------------------------------------
// Docker-Reader
// ---------------------------------------------------------------------

#[tokio::test]
async fn reads_only_listed_containers() {
    let r = Reader::start(
        vec![
            name_sel("web", "nginx"),
            Selector {
                kind: Match::Label("app".into(), "api".into()),
                source_name: "api-src".into(),
            },
        ],
        euid(),
    )
    .await;
    r.mock.set_running(&[
        ("id-web", "web", &[]),
        ("id-db", "db", &[("app", "database")]),
        ("id-api", "api-1", &[("app", "api")]),
        ("id-near", "web2", &[]),
    ]);
    let mut c = r.connect().await;
    // Lässt dem Reader Zeit, die Container zu finden.
    tokio::time::sleep(Duration::from_millis(400)).await;
    r.mock.feed("id-web").push(mux(1, &ts(10), "hello out"));
    r.mock.feed("id-web").push(mux(2, &ts(11), "hello err"));
    r.mock.feed("id-api").push(mux(1, &ts(12), "api line"));
    // Nicht konfigurierte Container: Zeilen würden ankommen, wenn gelesen.
    r.mock.feed("id-db").push(mux(1, &ts(13), "secret db"));
    r.mock.feed("id-near").push(mux(1, &ts(14), "near miss"));
    let mut got = collect_wire(&mut c, 3).await;
    got.sort_by(|a, b| a.msg.cmp(&b.msg));
    // Der Docker-Zeitstempel wird mitgegeben (hier: ca. jetzt).
    let now_ms = OffsetDateTime::now_utc().unix_timestamp() * 1000;
    assert!(got.iter().all(|l| (l.ts_ms - now_ms).abs() < 60_000));
    let got: Vec<WireLine> = got.into_iter().map(without_ts).collect();
    assert_eq!(
        got,
        [
            without_ts(w("api-src", "api-1", "stdout", "api line")),
            without_ts(w("nginx", "web", "stderr", "hello err")),
            without_ts(w("nginx", "web", "stdout", "hello out")),
        ]
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ids: Vec<String> = r.mock.log_requests().into_iter().map(|(i, _)| i).collect();
    assert!(ids.contains(&"id-web".to_owned()) && ids.contains(&"id-api".to_owned()));
    assert!(!ids.contains(&"id-db".to_owned()), "{ids:?}");
    assert!(!ids.contains(&"id-near".to_owned()), "{ids:?}");
    // Nur der Docker-Lese-Endpunkt wird angefragt.
    let paths = r.mock.state.lock().unwrap().paths.clone();
    assert!(paths
        .iter()
        .all(|p| p == "/containers/json" || p.ends_with("/logs") || p.ends_with("/json")));
    r.shutdown().await;
}

#[tokio::test]
async fn follows_restart_and_recreation_with_the_same_name() {
    let r = Reader::start(vec![name_sel("web", "nginx")], euid()).await;
    r.mock.set_running(&[("id-1", "web", &[])]);
    let mut c = r.connect().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let f1 = r.mock.feed("id-1");
    f1.push(mux(1, &ts(10), "before restart"));
    assert_eq!(next_wire(&mut c).await.msg, "before restart");
    // Container-Neustart: der Strom endet, der Container läuft wieder.
    f1.end_stream();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Docker liefert ab `since` (Sekunden): die alte Zeile kommt noch einmal
    // (mit älterem Zeitstempel als die zuletzt gesehene) und wird verworfen.
    f1.push(mux(1, &ts(-3_600_000), "old duplicate"));
    f1.push(mux(1, &ts(500), "after restart"));
    assert_eq!(next_wire(&mut c).await.msg, "after restart");
    let reqs = r.mock.log_requests();
    assert!(
        reqs.iter().filter(|(i, _)| i == "id-1").count() >= 2,
        "{reqs:?}"
    );
    // Neu angelegt: gleicher Name, neue ID; die alte ist nicht mehr gelistet.
    f1.end_stream();
    r.mock.set_running(&[("id-2", "web", &[])]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    r.mock.feed("id-2").push(mux(1, &ts(600), "recreated"));
    assert_eq!(next_wire(&mut c).await.msg, "recreated");
    assert!(r.mock.log_requests().iter().any(|(i, _)| i == "id-2"));
    r.shutdown().await;
}

#[tokio::test]
async fn rejects_foreign_peer_and_second_connection() {
    // Fremder Peer: UID passt nicht.
    let r = Reader::start(vec![name_sel("web", "nginx")], euid().wrapping_add(1)).await;
    r.mock.set_running(&[("id-web", "web", &[])]);
    let mut c = r.connect().await;
    r.mock.feed("id-web").push(mux(1, &ts(10), "not for you"));
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .expect("connection must be closed")
        .unwrap_or(0);
    assert_eq!(n, 0, "a foreign peer gets no data");
    r.shutdown().await;

    // Erlaubter Peer: nur eine Verbindung zugleich.
    let r = Reader::start(vec![name_sel("web", "nginx")], euid()).await;
    r.mock.set_running(&[("id-web", "web", &[])]);
    let mut first = r.connect().await;
    let mut second = r.connect().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
        .await
        .expect("second connection must be closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
    r.mock.feed("id-web").push(mux(1, &ts(10), "to the first"));
    assert_eq!(next_wire(&mut first).await.msg, "to the first");
    r.shutdown().await;
}

#[tokio::test]
async fn applies_backpressure_and_loses_nothing() {
    const N: usize = 30_000;
    let r = Reader::start(vec![name_sel("web", "nginx")], euid()).await;
    r.mock.set_running(&[("id-web", "web", &[])]);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let feed = r.mock.feed("id-web");
    let pad = "x".repeat(100);
    for i in 0..N {
        feed.push(mux(1, &ts(10), &format!("{i} {pad}")));
    }
    // Ohne verbundenen Daemon bleibt der Strom stehen: es wird nicht alles
    // gelesen und gepuffert.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sent = feed.sent.load(Ordering::SeqCst);
    assert!(
        sent > 0 && sent < N,
        "sent {sent} of {N} without a consumer"
    );
    // Mit Daemon kommt alles an, in Reihenfolge.
    let mut c = r.connect().await;
    for i in 0..N {
        let l = next_wire(&mut c).await;
        assert_eq!(l.msg, format!("{i} {pad}"), "line {i}");
    }
    r.shutdown().await;
}

#[tokio::test]
async fn a_noisy_container_is_rate_limited_and_does_not_starve_others() {
    // 20 Zeilen/s je Container; der laute Container sendet 2000 Zeilen.
    let r = Reader::start_limited(
        vec![
            name_sel("noisy", "noisy-src"),
            name_sel("quiet", "quiet-src"),
        ],
        euid(),
        20,
    )
    .await;
    r.mock
        .set_running(&[("id-noisy", "noisy", &[]), ("id-quiet", "quiet", &[])]);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let noisy = r.mock.feed("id-noisy");
    for i in 0..2000 {
        noisy.push(mux(1, &ts(10), &format!("noise {i}")));
    }
    let quiet = r.mock.feed("id-quiet");
    quiet.push(mux(1, &ts(20), "quiet line 1"));
    quiet.push(mux(1, &ts(21), "quiet line 2"));
    let mut c = r.connect().await;
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Ok(Some(body))) =
        tokio::time::timeout_at(deadline, read_frame(&mut c, MAX_FRAME)).await
    {
        got.push(serde_json::from_slice::<WireLine>(&body).unwrap());
    }
    let noisy_n = got.iter().filter(|l| l.ctr == "noisy").count();
    let quiet_n = got.iter().filter(|l| l.ctr == "quiet").count();
    assert_eq!(quiet_n, 2, "the quiet container is not affected");
    assert!(
        (10..=200).contains(&noisy_n),
        "noisy container delivered {noisy_n} of 2000 lines"
    );
    r.shutdown().await;
}

// ---------------------------------------------------------------------
// Daemon-Quelle
// ---------------------------------------------------------------------

fn source_cfg(sock: &Path, uid: u32) -> DockerSourceConfig {
    DockerSourceConfig {
        socket: sock.to_path_buf(),
        reader_uid: uid,
        sources: ["nginx".to_owned()].into(),
        max_line_age: Duration::from_secs(600),
    }
}

async fn recv(rx: &mut mpsc::Receiver<LogLine>) -> LogLine {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("timeout waiting for a line")
        .expect("source ended")
}

#[tokio::test]
async fn source_checks_the_reader_identity() {
    let dir = TempDir::new();
    let sock = dir.private_dir("s").join("r.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let frame = serde_json::to_vec(&w("nginx", "web", "stdout", "hi")).unwrap();
    let f2 = frame.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let f = f2.clone();
            tokio::spawn(async move {
                let _ = write_frame(&mut s, &f).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    // Falscher Reader-Benutzer: der Peer wird abgewiesen.
    let (tx, mut rx) = mpsc::channel(8);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(docker::run(
        source_cfg(&sock, euid().wrapping_add(1)),
        tx,
        stop_rx,
    ));
    assert!(tokio::time::timeout(Duration::from_millis(1500), rx.recv())
        .await
        .is_err());
    stop.send_replace(true);
    t.await.unwrap();
    // Richtiger Benutzer.
    let (tx, mut rx) = mpsc::channel(8);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(docker::run(source_cfg(&sock, euid()), tx, stop_rx));
    let l = recv(&mut rx).await;
    assert_eq!(
        (l.source_id.as_str(), l.text.as_str()),
        ("docker:nginx", "hi")
    );
    assert_eq!(l.trust, SourceTrust::Container);
    stop.send_replace(true);
    t.await.unwrap();
}

#[tokio::test]
async fn source_enforces_the_frame_limit_and_drops_invalid_lines() {
    let dir = TempDir::new();
    let sock = dir.private_dir("s").join("r.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let c2 = conns.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let n = c2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if n == 0 {
                    // Ungültiges und zu großes Material: erst unbekannte
                    // Quelle, Steuerzeichen, dann ein Rahmen über dem Limit.
                    for bad in [
                        w("other", "web", "stdout", "unknown source"),
                        w("nginx", "web", "stdout", "a\nFailed password"),
                        w("nginx", "web", "stdin", "bad stream"),
                    ] {
                        write_frame(&mut s, &serde_json::to_vec(&bad).unwrap())
                            .await
                            .unwrap();
                    }
                    let good = serde_json::to_vec(&w("nginx", "web", "stdout", "kept")).unwrap();
                    write_frame(&mut s, &good).await.unwrap();
                    let huge = vec![b'x'; MAX_FRAME + 1];
                    let _ = write_frame(&mut s, &huge).await;
                    // Die Gegenseite beendet die Verbindung.
                    let mut b = [0u8; 1];
                    let _ = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await;
                } else {
                    let good = serde_json::to_vec(&w("nginx", "web", "stdout", "again")).unwrap();
                    let _ = write_frame(&mut s, &good).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
    });
    let (tx, mut rx) = mpsc::channel(8);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(docker::run(source_cfg(&sock, euid()), tx, stop_rx));
    assert_eq!(recv(&mut rx).await.text, "kept");
    // Nach dem Rahmen über dem Limit wird neu verbunden.
    assert_eq!(recv(&mut rx).await.text, "again");
    assert!(conns.load(Ordering::SeqCst) >= 2);
    assert!(rx.try_recv().is_err());
    stop.send_replace(true);
    t.await.unwrap();
}

#[tokio::test]
async fn source_uses_the_docker_timestamp_and_drops_old_lines() {
    let dir = TempDir::new();
    let sock = dir.private_dir("s").join("r.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let now_ms = OffsetDateTime::now_utc().unix_timestamp() * 1000;
        for (msg, ts_ms) in [
            ("stale", now_ms - 3_600_000),
            ("two minutes old", now_ms - 120_000),
        ] {
            let mut wl = w("nginx", "web", "stdout", msg);
            wl.ts_ms = ts_ms;
            write_frame(&mut s, &serde_json::to_vec(&wl).unwrap())
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let (tx, mut rx) = mpsc::channel(8);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(docker::run(source_cfg(&sock, euid()), tx, stop_rx));
    let l = recv(&mut rx).await;
    assert_eq!(l.text, "two minutes old");
    let age = OffsetDateTime::now_utc() - l.received_at;
    assert!(age > time::Duration::seconds(110) && age < time::Duration::seconds(140));
    assert!(rx.try_recv().is_err());
    stop.send_replace(true);
    t.await.unwrap();
}

#[tokio::test]
async fn source_waits_for_a_reader_that_is_not_there_yet() {
    let dir = TempDir::new();
    let sock = dir.private_dir("s").join("r.sock");
    let (tx, mut rx) = mpsc::channel(8);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(docker::run(source_cfg(&sock, euid()), tx, stop_rx));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let f = serde_json::to_vec(&w("nginx", "web", "stdout", "late")).unwrap();
        write_frame(&mut s, &f).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    assert_eq!(recv(&mut rx).await.text, "late");
    stop.send_replace(true);
    t.await.unwrap();
}

// ---------------------------------------------------------------------
// Ende-zu-Ende: Container-Zeilen -> Detector -> Signal
// ---------------------------------------------------------------------

const SCENARIOS: &str = r#"
version = 1
issued_at = 1760000000

[[scenario]]
name = "ssh-bruteforce"
description = "Fehlgeschlagene SSH-Passwort-Logins"
sources = ["docker:ssh", "k8s:ssh"]
patterns = ['^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 5
window_secs = 600
severity = 5
"#;

fn detector() -> Detector {
    Detector::new(
        ScenarioSet::parse_toml(SCENARIOS).unwrap().scenarios,
        DetectorConfig::default(),
    )
}

#[tokio::test]
async fn docker_lines_become_a_signal_without_immediate_block() {
    let r = Reader::start(vec![name_sel("sshd-ctr", "ssh")], euid()).await;
    r.mock.set_running(&[("id-ssh", "sshd-ctr", &[])]);
    let (tx, mut rx) = mpsc::channel(64);
    let (stop, stop_rx) = watch::channel(false);
    let src = tokio::spawn(docker::run(
        DockerSourceConfig {
            socket: r.sock.clone(),
            reader_uid: euid(),
            sources: ["ssh".to_owned()].into(),
            max_line_age: Duration::from_secs(600),
        },
        tx,
        stop_rx,
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let feed = r.mock.feed("id-ssh");
    for i in 0..5 {
        feed.push(mux(
            2,
            &ts(10 + i),
            &format!("Failed password for invalid user u{i} from 45.33.32.156 port 22 ssh2"),
        ));
    }
    let mut det = detector();
    let mut out = Vec::new();
    for _ in 0..5 {
        out.extend(det.process(&recv(&mut rx).await));
    }
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].scenario, "ssh-bruteforce");
    assert_eq!(out[0].ip.to_string(), "45.33.32.156");
    assert!(
        !out[0].immediate_block_eligible,
        "container logs never block immediately"
    );
    let signal = out[0].to_signal();
    assert_eq!(signal.scenario, "ssh-bruteforce");
    stop.send_replace(true);
    src.await.unwrap();
    r.shutdown().await;
}

#[tokio::test]
async fn kubernetes_pod_log_becomes_a_signal() {
    let dir = TempDir::new();
    let base = dir.0.join("pods");
    let cdir = base.join("prod_ssh-1_0a1b2c3d").join("sshd");
    std::fs::create_dir_all(&cdir).unwrap();
    let log = cdir.join("0.log");
    std::fs::write(&log, "").unwrap();
    let store = Arc::new(Store::open_in_memory().await.unwrap());
    let cfg = KubernetesSection {
        base_path: base,
        pods: vec![PodSelector {
            namespace: "prod".into(),
            pod: "ssh-*".into(),
            container: "sshd".into(),
            source_name: Some("ssh".into()),
        }],
        max_files_per_selector: 64,
        max_line_age_secs: 600,
    };
    let (tx, mut rx) = mpsc::channel(64);
    let (stop, stop_rx) = watch::channel(false);
    let t = tokio::spawn(kubernetes::run(cfg, store, tx, stop_rx));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut content = String::new();
    for i in 0..5 {
        // Jede Zeile in zwei CRI-Teilen (P + F).
        content.push_str(&format!(
            "{t} stderr P Failed password for invalid user u{i} \n{t} stderr F from 45.33.32.157 port 22 ssh2\n",
            t = ts(i)
        ));
    }
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    std::io::Write::write_all(&mut f, content.as_bytes()).unwrap();
    let mut det = detector();
    let mut out = Vec::new();
    for _ in 0..5 {
        let l = recv(&mut rx).await;
        assert_eq!(l.trust, SourceTrust::Container);
        out.extend(det.process(&l));
    }
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ip.to_string(), "45.33.32.157");
    assert!(!out[0].immediate_block_eligible);
    stop.send_replace(true);
    t.await.unwrap().unwrap();
}
