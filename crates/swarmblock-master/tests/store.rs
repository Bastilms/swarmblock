#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_master::store::*;
use swarmblock_proto::v1::{Action, DecisionBody, IpPrefix};

struct TempDb(PathBuf);
impl TempDb {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-db-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> PathBuf {
        self.0.join("master.db")
    }
}
impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn mem() -> SqliteStore {
    SqliteStore::open_in_memory(SqliteOptions::default())
        .await
        .unwrap()
}

async fn mem_with_zones(zones: &[&str]) -> SqliteStore {
    let s = mem().await;
    for z in zones {
        s.create_zone(z, "{}", 1).await.unwrap();
    }
    s
}

fn decision(n: u8, expires: i64) -> DecisionBody {
    DecisionBody {
        decision_id: vec![n; 16],
        target: Some(IpPrefix {
            addr: vec![192, 0, 2, n],
            prefix_len: 32,
        }),
        action: Action::Block as i32,
        expires_at_ms: expires,
        created_at_ms: 1,
        ..Default::default()
    }
}

fn hash(n: u8) -> [u8; 32] {
    *blake3::hash(&[n]).as_bytes()
}

#[tokio::test]
async fn migrations_run_and_are_idempotent() {
    let t = TempDb::new();
    let s = SqliteStore::open(&t.path(), SqliteOptions::default())
        .await
        .unwrap();
    s.create_zone("zone-a", "{}", 1).await.unwrap();
    s.close().await;
    // erneutes Oeffnen: Migrationen bereits angewendet, Daten vorhanden
    let s = SqliteStore::open(&t.path(), SqliteOptions::default())
        .await
        .unwrap();
    assert_eq!(s.list_zones().await.unwrap().len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(t.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn zones_and_validation() {
    let s = mem().await;
    s.create_zone("zone-a", "{\"k\":1}", 5).await.unwrap();
    assert!(matches!(
        s.create_zone("zone-a", "{}", 5).await,
        Err(StoreError::AlreadyExists)
    ));
    for bad in ["", "Zone", "a b", "a_b", &"x".repeat(65)] {
        assert!(matches!(
            s.create_zone(bad, "{}", 1).await,
            Err(StoreError::InvalidInput(_))
        ));
    }
    s.set_zone_dry_run("zone-a", true, Some(99)).await.unwrap();
    let z = s.get_zone("zone-a").await.unwrap().unwrap();
    assert!(z.dry_run);
    assert_eq!(z.dry_run_until, Some(99));
    assert_eq!(z.version, 0);
    assert!(matches!(
        s.set_zone_dry_run("nope", true, None).await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn token_redeem_once_only() {
    let s = mem_with_zones(&["zone-a", "zone-b"]).await;
    let h = hash(1);
    s.create_token(&h, "zone-a", ClientKind::Bouncer, 1_000, "admin")
        .await
        .unwrap();
    // erster Versuch klappt (Zone kommt aus dem Datensatz), zweiter nicht
    assert_eq!(
        s.redeem_token(&h, 10).await.unwrap(),
        RedeemedToken {
            zone_id: "zone-a".into(),
            kind: ClientKind::Bouncer
        }
    );
    assert!(matches!(
        s.redeem_token(&h, 11).await,
        Err(StoreError::TokenInvalid)
    ));
    // unbekannt
    assert!(matches!(
        s.redeem_token(&hash(9), 10).await,
        Err(StoreError::TokenInvalid)
    ));
    // abgelaufen (expires_at == now gilt als abgelaufen)
    let h2 = hash(2);
    s.create_token(&h2, "zone-a", ClientKind::Client, 1_000, "admin")
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_token(&h2, 1_000).await,
        Err(StoreError::TokenInvalid)
    ));
    // widerrufen
    let h3 = hash(3);
    s.create_token(&h3, "zone-a", ClientKind::Client, 1_000, "admin")
        .await
        .unwrap();
    s.revoke(RevocationKind::TokenHash, &h3, "leaked", 5)
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_token(&h3, 10).await,
        Err(StoreError::TokenInvalid)
    ));
    // Aufraeumen
    assert_eq!(s.prune_tokens(2_000).await.unwrap(), 3);
}

#[tokio::test]
async fn token_parallel_redeem_exactly_one_wins() {
    let t = TempDb::new();
    let s = Arc::new(
        SqliteStore::open(&t.path(), SqliteOptions::default())
            .await
            .unwrap(),
    );
    s.create_zone("zone-a", "{}", 1).await.unwrap();
    let h = hash(7);
    s.create_token(&h, "zone-a", ClientKind::Client, 10_000, "admin")
        .await
        .unwrap();
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = s.clone();
        handles.push(tokio::spawn(async move { s.redeem_token(&h, 5).await }));
    }
    let mut ok = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok += 1,
            Err(StoreError::TokenInvalid) => {}
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!(ok, 1);
}

#[tokio::test]
async fn client_lifecycle() {
    let s = mem_with_zones(&["zone-a"]).await;
    let kp = HybridKeyPair::generate().unwrap();
    let new = NewClient {
        zone_id: "zone-a".into(),
        client_id: "client-1".into(),
        kind: ClientKind::Client,
        hybrid_public_key: kp.public_key().to_bytes(),
        cert_serial: Some(vec![1, 2, 3]),
        enrolled_at: 100,
    };
    let c = s.add_client(&new).await.unwrap();
    assert_eq!(c.status, ClientStatus::Pending);
    assert_eq!(c.key_id, *kp.key_id().as_bytes());
    assert!(matches!(
        s.add_client(&new).await,
        Err(StoreError::AlreadyExists)
    ));
    // gleicher Key unter anderer ID: ebenfalls abgelehnt
    let mut dup = new.clone();
    dup.client_id = "client-2".into();
    assert!(matches!(
        s.add_client(&dup).await,
        Err(StoreError::AlreadyExists)
    ));
    // ungueltiger Key
    let mut bad = new.clone();
    bad.client_id = "client-3".into();
    bad.hybrid_public_key = vec![1, 2, 3];
    assert!(matches!(
        s.add_client(&bad).await,
        Err(StoreError::InvalidInput(_))
    ));

    s.set_client_status("zone-a", "client-1", ClientStatus::Active)
        .await
        .unwrap();
    assert_eq!(
        s.get_client("zone-a", "client-1")
            .await
            .unwrap()
            .unwrap()
            .status,
        ClientStatus::Active
    );
    s.set_client_status("zone-a", "client-1", ClientStatus::Suspended)
        .await
        .unwrap();
    s.set_client_dry_run("zone-a", "client-1", true, Some(50))
        .await
        .unwrap();
    s.set_client_cert_serial("zone-a", "client-1", &[9, 9])
        .await
        .unwrap();
    s.touch_client("zone-a", "client-1", 777).await.unwrap();
    let c = s
        .get_client_by_key_id(kp.key_id().as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.status, ClientStatus::Suspended);
    assert!(c.dry_run);
    assert_eq!(c.dry_run_until, Some(50));
    assert_eq!(c.cert_serial, Some(vec![9, 9]));
    assert_eq!(c.prev_cert_serial, None);
    assert_eq!(c.last_seen, Some(777));

    // Zertifikatserneuerung: nur aktiv, passende Seriennummer, Mindestabstand.
    use swarmblock_master::store::CertRenewal;
    async fn renew(s: &SqliteStore, expected: &[u8], new: &[u8], now: i64) -> CertRenewal {
        s.renew_client_cert("zone-a", "client-1", expected, new, now, 1_000)
            .await
            .unwrap()
    }
    assert_eq!(
        renew(&s, &[9, 9], &[7], 10_000).await,
        CertRenewal::Conflict
    ); // suspendiert
    s.set_client_status("zone-a", "client-1", ClientStatus::Active)
        .await
        .unwrap();
    assert_eq!(renew(&s, &[1], &[7], 10_000).await, CertRenewal::Conflict); // falsche Seriennummer
    assert_eq!(renew(&s, &[9, 9], &[7], 10_000).await, CertRenewal::Renewed);
    let c = s.get_client("zone-a", "client-1").await.unwrap().unwrap();
    assert_eq!(c.cert_serial, Some(vec![7]));
    assert_eq!(c.prev_cert_serial, Some(vec![9, 9]));
    assert_eq!(c.cert_renewed_at, Some(10_000));
    assert_eq!(
        renew(&s, &[7], &[8], 10_500).await,
        CertRenewal::RateLimited
    );
    assert_eq!(renew(&s, &[7], &[8], 11_000).await, CertRenewal::Renewed);
    let c = s.get_client("zone-a", "client-1").await.unwrap().unwrap();
    assert_eq!(
        (c.cert_serial, c.prev_cert_serial),
        (Some(vec![8]), Some(vec![7]))
    );
    assert!(matches!(
        s.renew_client_cert("zone-a", "ghost", &[8], &[9], 99_000, 1_000)
            .await,
        Err(StoreError::NotFound)
    ));
    s.set_client_status("zone-a", "client-1", ClientStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(s.list_clients("zone-a").await.unwrap().len(), 1);

    assert!(matches!(
        s.set_client_status("zone-a", "ghost", ClientStatus::Active)
            .await,
        Err(StoreError::NotFound)
    ));
    s.remove_client("zone-a", "client-1").await.unwrap();
    assert!(s.get_client("zone-a", "client-1").await.unwrap().is_none());
    assert!(matches!(
        s.remove_client("zone-a", "client-1").await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn revocations() {
    let s = mem().await;
    assert!(!s
        .is_revoked(RevocationKind::CertSerial, &[1])
        .await
        .unwrap());
    s.revoke(RevocationKind::CertSerial, &[1], "removed", 5)
        .await
        .unwrap();
    s.revoke(RevocationKind::CertSerial, &[1], "again", 6)
        .await
        .unwrap(); // idempotent
    assert!(s
        .is_revoked(RevocationKind::CertSerial, &[1])
        .await
        .unwrap());
    // gleicher Wert, andere Art: nicht gesperrt
    assert!(!s.is_revoked(RevocationKind::KeyId, &[1]).await.unwrap());
    assert!(!s
        .is_revoked(RevocationKind::CertSerial, &[2])
        .await
        .unwrap());
    s.revoke(RevocationKind::KeyId, &[7; 32], "x", 7)
        .await
        .unwrap();
    let list = s.list_revocations().await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].reason, "removed");
    assert!(matches!(
        s.revoke(RevocationKind::KeyId, &[], "x", 1).await,
        Err(StoreError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn versions_monotonic_and_independent_per_zone() {
    let s = mem_with_zones(&["zone-a", "zone-b"]).await;
    let a1 = s.put_decision("zone-a", decision(1, 1_000)).await.unwrap();
    let a2 = s.put_decision("zone-a", decision(2, 1_000)).await.unwrap();
    let b1 = s.put_decision("zone-b", decision(1, 1_000)).await.unwrap();
    let a3 = s.put_decision("zone-a", decision(3, 1_000)).await.unwrap();
    assert_eq!((a1.version, a2.version, a3.version), (1, 2, 3));
    assert_eq!(b1.version, 1);
    assert_eq!(b1.zone_id, "zone-b");
    assert_eq!(s.get_zone("zone-a").await.unwrap().unwrap().version, 3);
    assert_eq!(s.get_zone("zone-b").await.unwrap().unwrap().version, 1);
    // Entfernen vergibt ebenfalls eine neue Version
    assert_eq!(
        s.remove_decision("zone-a", &[1; 16], 10).await.unwrap(),
        Some(4)
    );
    assert_eq!(
        s.remove_decision("zone-a", &[1; 16], 11).await.unwrap(),
        None
    );
    // unbekannte Zone / ungueltige Decision
    assert!(matches!(
        s.put_decision("zone-x", decision(1, 1_000)).await,
        Err(StoreError::NotFound)
    ));
    let mut bad = decision(1, 1_000);
    bad.decision_id = vec![1; 3];
    assert!(matches!(
        s.put_decision("zone-a", bad).await,
        Err(StoreError::InvalidInput(_))
    ));
    let mut bad = decision(1, 1_000);
    bad.target = Some(IpPrefix {
        addr: vec![1, 2, 3, 4],
        prefix_len: 33,
    });
    assert!(s.put_decision("zone-a", bad).await.is_err());
    let mut bad = decision(1, 1_000);
    bad.action = 0;
    assert!(s.put_decision("zone-a", bad).await.is_err());
    // fehlgeschlagene Puts verbrauchen keine Version
    assert_eq!(s.get_zone("zone-a").await.unwrap().unwrap().version, 4);
}

#[tokio::test]
async fn parallel_puts_get_unique_versions() {
    let t = TempDb::new();
    let s = Arc::new(
        SqliteStore::open(&t.path(), SqliteOptions::default())
            .await
            .unwrap(),
    );
    s.create_zone("zone-a", "{}", 1).await.unwrap();
    let mut handles = Vec::new();
    for n in 0..20u8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move {
            s.put_decision("zone-a", decision(n + 1, 1_000))
                .await
                .unwrap()
                .version
        }));
    }
    let mut versions = Vec::new();
    for h in handles {
        versions.push(h.await.unwrap());
    }
    versions.sort_unstable();
    assert_eq!(versions, (1..=20).collect::<Vec<u64>>());
}

#[tokio::test]
async fn active_decisions_and_snapshot() {
    let s = mem_with_zones(&["zone-a"]).await;
    s.put_decision("zone-a", decision(1, 100)).await.unwrap();
    s.put_decision("zone-a", decision(2, 1_000)).await.unwrap();
    s.put_decision("zone-a", decision(3, 1_000)).await.unwrap();
    s.remove_decision("zone-a", &[3; 16], 5).await.unwrap();
    let act = s.active_decisions("zone-a", 50).await.unwrap();
    assert_eq!(act.len(), 2);
    let act = s.active_decisions("zone-a", 100).await.unwrap();
    assert_eq!(act.len(), 1); // expires_at == now: nicht mehr aktiv
    assert_eq!(act[0].decision_id, vec![2; 16]);
    let snap = s.snapshot("zone-a", 50).await.unwrap();
    assert_eq!(snap.version, 4);
    assert_eq!(snap.decisions.len(), 2);
    assert!(matches!(
        s.snapshot("nope", 0).await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn changes_since_upserts_and_removes() {
    let s = mem_with_zones(&["zone-a", "zone-b"]).await;
    s.put_decision("zone-a", decision(1, 1_000)).await.unwrap(); // v1
    s.put_decision("zone-a", decision(2, 1_000)).await.unwrap(); // v2
    s.put_decision("zone-b", decision(9, 1_000)).await.unwrap(); // andere Zone
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 0).await.unwrap() else {
        panic!("expected changes");
    };
    assert_eq!((c.from_version, c.to_version), (0, 2));
    assert_eq!(c.entries.len(), 2);
    assert!(matches!(&c.entries[0], Change::Upsert(d) if d.version == 1));

    s.remove_decision("zone-a", &[1; 16], 10).await.unwrap(); // v3
    s.put_decision("zone-a", decision(2, 2_000)).await.unwrap(); // v4: Ersatz
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 2).await.unwrap() else {
        panic!("expected changes");
    };
    assert_eq!(c.to_version, 4);
    assert_eq!(c.entries.len(), 2);
    assert_eq!(
        c.entries[0],
        Change::Remove {
            decision_id: vec![1; 16],
            version: 3
        }
    );
    assert!(
        matches!(&c.entries[1], Change::Upsert(d) if d.version == 4 && d.expires_at_ms == 2_000)
    );

    // ab Stand: leer
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 4).await.unwrap() else {
        panic!("expected changes");
    };
    assert!(c.entries.is_empty());
    // Cursor aus der Zukunft: Snapshot
    assert_eq!(
        s.changes_since("zone-a", 5).await.unwrap(),
        ChangesResult::NeedSnapshot
    );
    // Upsert gefolgt von Remove derselben Decision: nur Remove
    s.put_decision("zone-a", decision(5, 1_000)).await.unwrap(); // v5
    s.remove_decision("zone-a", &[5; 16], 11).await.unwrap(); // v6
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 4).await.unwrap() else {
        panic!("expected changes");
    };
    assert_eq!(c.entries.len(), 1);
    assert!(matches!(&c.entries[0], Change::Remove { version: 6, .. }));
}

#[tokio::test]
async fn log_compaction_forces_snapshot() {
    let s = SqliteStore::open_in_memory(SqliteOptions {
        log_retention_versions: 2,
        ..SqliteOptions::default()
    })
    .await
    .unwrap();
    s.create_zone("zone-a", "{}", 1).await.unwrap();
    for n in 1..=5 {
        s.put_decision("zone-a", decision(n, 1_000)).await.unwrap(); // v1..v5
    }
    s.remove_decision("zone-a", &[1; 16], 9).await.unwrap(); // v6
                                                             // behalten: letzte 2 Versionen -> compacted_through = 4, geloescht v1..v4
    assert_eq!(s.compact_log().await.unwrap(), 4);
    assert_eq!(s.compact_log().await.unwrap(), 0);
    assert_eq!(
        s.changes_since("zone-a", 0).await.unwrap(),
        ChangesResult::NeedSnapshot
    );
    assert_eq!(
        s.changes_since("zone-a", 3).await.unwrap(),
        ChangesResult::NeedSnapshot
    );
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 4).await.unwrap() else {
        panic!("expected changes");
    };
    assert_eq!(c.entries.len(), 2); // v5 upsert, v6 remove
                                    // Snapshot bleibt korrekt
    let snap = s.snapshot("zone-a", 0).await.unwrap();
    assert_eq!(snap.version, 6);
    assert_eq!(snap.decisions.len(), 4);
}

#[tokio::test]
async fn expire_removes_with_log_entry() {
    let s = mem_with_zones(&["zone-a", "zone-b"]).await;
    s.put_decision("zone-a", decision(1, 100)).await.unwrap(); // v1
    s.put_decision("zone-a", decision(2, 500)).await.unwrap(); // v2
    s.put_decision("zone-b", decision(1, 100)).await.unwrap(); // v1
    assert!(s.expire(99).await.unwrap().is_empty());
    let exp = s.expire(100).await.unwrap();
    assert_eq!(exp.len(), 2);
    let a = exp.iter().find(|e| e.zone_id == "zone-a").unwrap();
    assert_eq!((a.version, a.decision_id.clone()), (3, vec![1; 16]));
    assert!(s.expire(100).await.unwrap().is_empty()); // idempotent
    assert_eq!(s.active_decisions("zone-a", 100).await.unwrap().len(), 1);
    let ChangesResult::Changes(c) = s.changes_since("zone-a", 2).await.unwrap() else {
        panic!("expected changes");
    };
    assert_eq!(
        c.entries,
        vec![Change::Remove {
            decision_id: vec![1; 16],
            version: 3
        }]
    );
}

#[tokio::test]
async fn strikes() {
    let s = mem().await;
    let t = IpPrefix {
        addr: vec![203, 0, 113, 5],
        prefix_len: 32,
    };
    assert!(s.get_strike(&t).await.unwrap().is_none());
    s.set_strike(
        &t,
        Strike {
            strike: 2,
            last_expires_at: 50,
        },
    )
    .await
    .unwrap();
    s.set_strike(
        &t,
        Strike {
            strike: 3,
            last_expires_at: 60,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        s.get_strike(&t).await.unwrap().unwrap(),
        Strike {
            strike: 3,
            last_expires_at: 60
        }
    );
    assert_eq!(s.prune_strikes(60).await.unwrap(), 0);
    assert_eq!(s.prune_strikes(61).await.unwrap(), 1);
}

#[tokio::test]
async fn replay_protection_and_cleanup() {
    let s = mem().await;
    assert!(!s.has_seen_batch("client-1", b"b1").await.unwrap());
    assert!(s.record_batch("client-1", b"b1", 100).await.unwrap());
    assert!(!s.record_batch("client-1", b"b1", 101).await.unwrap()); // Replay
    assert!(s.has_seen_batch("client-1", b"b1").await.unwrap());
    // gleiche Batch-ID bei anderem Client ist unabhaengig
    assert!(s.record_batch("client-2", b"b1", 150).await.unwrap());
    assert!(s.record_batch("client-1", b"b2", 200).await.unwrap());
    assert_eq!(s.prune_seen_batches(150).await.unwrap(), 1);
    assert!(!s.has_seen_batch("client-1", b"b1").await.unwrap());
    assert!(s.has_seen_batch("client-2", b"b1").await.unwrap());
    assert!(matches!(
        s.record_batch("client-1", b"", 1).await,
        Err(StoreError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn audit_append_only() {
    let s = mem().await;
    let ev = |at: i64, action: &str| NewAuditEvent {
        at,
        actor: "admin-1".into(),
        action: action.into(),
        target: Some("zone-a".into()),
        details: serde_json::json!({"k": at}),
    };
    let id1 = s.append(&ev(10, "client.approve")).await.unwrap();
    let id2 = s.append(&ev(20, "dry_run.on")).await.unwrap();
    assert!(id2 > id1);
    let list = s.list(10, None).await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, id2); // neueste zuerst
    assert_eq!(list[1].details, serde_json::json!({"k": 10}));
    assert_eq!(s.list(10, Some(id2)).await.unwrap().len(), 1);
    // Aenderungen sind per Trigger verboten
    let pool_err = {
        // ueber die oeffentliche API gibt es kein UPDATE; Trigger separat pruefen
        let t = TempDb::new();
        let st = SqliteStore::open(&t.path(), SqliteOptions::default())
            .await
            .unwrap();
        st.append(&ev(1, "x")).await.unwrap();
        st.close().await;
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(t.path());
        let pool = sqlx::SqlitePool::connect_with(opts).await.unwrap();
        sqlx::query("UPDATE audit_events SET actor = 'evil'")
            .execute(&pool)
            .await
            .is_err()
    };
    assert!(pool_err);
    // Aufbewahrung
    assert_eq!(s.prune(15).await.unwrap(), 1);
    assert_eq!(s.list(10, None).await.unwrap().len(), 1);
    // Validierung
    let mut bad = ev(1, "x");
    bad.actor = String::new();
    assert!(matches!(
        s.append(&bad).await,
        Err(StoreError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn master_state() {
    let s = mem().await;
    assert!(s.get_state("master_id").await.unwrap().is_none());
    s.set_state("master_id", "master-1").await.unwrap();
    s.set_state("master_id", "master-2").await.unwrap();
    assert_eq!(s.get_state("master_id").await.unwrap().unwrap(), "master-2");
}

// ------------------------------------------------ Haertung (Review F2, F3, F8)

#[tokio::test]
async fn revocation_tombstones_expire_and_are_capped_per_source() {
    let s = mem().await;
    let t = |n: u8, src: &str, expires: i64| NewRevocationTombstone {
        origin_master_id: "origin".into(),
        remote_decision_id: vec![n; 16],
        version: 0,
        source_peer_id: src.into(),
        revoked_at: 1,
        expires_at: expires,
    };
    for n in 1..=3 {
        s.add_revocation_tombstone(&t(n, "p1", 1_000), 2)
            .await
            .unwrap();
    }
    s.add_revocation_tombstone(&t(9, "p2", 1_000), 2)
        .await
        .unwrap();
    // Je Absender hoechstens 2: der aelteste (n = 1) ist verdraengt, p2 unberuehrt.
    assert!(!s
        .has_revocation_tombstone("origin", &[1; 16], 0, 10)
        .await
        .unwrap());
    assert!(s
        .has_revocation_tombstone("origin", &[2; 16], 0, 10)
        .await
        .unwrap());
    assert!(s
        .has_revocation_tombstone("origin", &[3; 16], 0, 10)
        .await
        .unwrap());
    assert!(s
        .has_revocation_tombstone("origin", &[9; 16], 0, 10)
        .await
        .unwrap());
    // Andere Version/Origin: nicht betroffen.
    assert!(!s
        .has_revocation_tombstone("origin", &[2; 16], 1, 10)
        .await
        .unwrap());
    assert!(!s
        .has_revocation_tombstone("other", &[2; 16], 0, 10)
        .await
        .unwrap());
    // Abgelaufen und aufgeraeumt.
    assert!(!s
        .has_revocation_tombstone("origin", &[2; 16], 0, 1_000)
        .await
        .unwrap());
    assert_eq!(s.prune_peer_revocations(2_000).await.unwrap(), 3);
}

#[tokio::test]
async fn key_directory_rollback_counter_is_bound_to_the_issuer_key() {
    let s = mem().await;
    let d = |version: u64, key: u8| StoredKeyDirectory {
        issuer_master_id: "com".into(),
        issuer_key_id: vec![key; 32],
        version,
        valid_until: 10,
        signed: vec![1],
    };
    assert!(s.put_key_directory(&d(5, 1), 1).await.unwrap());
    assert!(!s.put_key_directory(&d(5, 1), 2).await.unwrap());
    assert!(!s.put_key_directory(&d(4, 1), 2).await.unwrap());
    assert!(s.put_key_directory(&d(6, 1), 3).await.unwrap());
    // Anderer Schluessel: niedrigere Version ersetzt die Zeile.
    assert!(s.put_key_directory(&d(1, 2), 4).await.unwrap());
    let got = s.get_key_directory("com").await.unwrap().unwrap();
    assert_eq!((got.version, got.issuer_key_id), (1, vec![2; 32]));
}

#[tokio::test]
async fn peer_decisions_are_found_by_origin_and_remote_id() {
    let s = mem().await;
    let row = |zone: &str, origin: &str, id: u8| NewPeerDecision {
        zone_id: zone.into(),
        origin_master_id: origin.into(),
        remote_decision_id: vec![id; 16],
        peer_id: "p".into(),
        contributors: vec!["p".into()],
        local_decision_id: None,
        enforced: false,
        target: "192.0.2.1/32".into(),
        covered: 1,
        created_at: 1,
        expires_at: 1_000,
        foreign_decision: vec![],
        body: vec![],
    };
    for r in [
        row("z1", "o", 1),
        row("z2", "o", 1),
        row("z1", "o", 2),
        row("z1", "x", 1),
    ] {
        assert!(s.add_peer_decision(&r).await.unwrap());
    }
    assert_eq!(
        s.active_peer_decisions_by_remote("o", &[1; 16], 10)
            .await
            .unwrap()
            .len(),
        2
    );
    let first = s
        .active_peer_decisions_by_remote("o", &[1; 16], 10)
        .await
        .unwrap()[0]
        .id;
    assert!(s
        .mark_peer_decision_removed(first, 11, "revoked")
        .await
        .unwrap());
    assert_eq!(
        s.active_peer_decisions_by_remote("o", &[1; 16], 12)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(s
        .active_peer_decisions_by_remote("o", &[1; 16], 1_000)
        .await
        .unwrap()
        .is_empty());
}
