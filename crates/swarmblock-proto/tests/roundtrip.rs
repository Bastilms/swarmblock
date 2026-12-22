use prost::Message;
use swarmblock_proto::v1::{
    peer_envelope, Action, CaseKind, Decision, DecisionBody, EnforcerCase, EnforcerCounters,
    EnforcerReport, EnforcerState, Evidence, HeartbeatRequest, IpPrefix, PeerEnvelope, Signal,
    SignalBatch, Signed,
};

#[test]
fn signed_signal_batch_roundtrip() {
    let batch = SignalBatch {
        batch_id: vec![7; 16],
        signals: vec![Signal {
            signal_id: vec![1; 16],
            source_ip: vec![192, 0, 2, 1],
            scenario: "ssh-bruteforce".into(),
            severity: 5,
            evidence: Some(Evidence {
                count: 10,
                protocol: "ssh".into(),
                tcp_established: true,
                ..Default::default()
            }),
            observed_at_ms: 1_700_000_000_000,
        }],
        sent_at_ms: 1_700_000_001_000,
    };
    let signed = Signed {
        payload: batch.encode_to_vec(),
        key_id: vec![0xAA; 32],
        signature: vec![0xBB; 64 + 3309],
    };

    let wire = signed.encode_to_vec();
    let decoded = Signed::decode(wire.as_slice()).unwrap();
    assert_eq!(decoded, signed);
    // The payload stays byte-exact and is only decoded afterwards.
    assert_eq!(decoded.payload, signed.payload);
    assert_eq!(
        SignalBatch::decode(decoded.payload.as_slice()).unwrap(),
        batch
    );
}

#[test]
fn signed_peer_envelope_decision_roundtrip() {
    let body = DecisionBody {
        decision_id: vec![3; 16],
        zone_id: "zone-a".into(),
        target: Some(IpPrefix {
            addr: vec![192, 0, 2, 1],
            prefix_len: 32,
        }),
        action: Action::Block as i32,
        origin_master_id: "master-1".into(),
        ..Default::default()
    };
    let decision = Decision {
        origin: Some(Signed {
            payload: body.encode_to_vec(),
            key_id: vec![0x11; 32],
            signature: vec![0x22; 64 + 3309],
        }),
        provenance: vec![],
    };
    let envelope = PeerEnvelope {
        sequence: 42,
        valid_from_ms: 1_700_000_000_000,
        valid_until_ms: 1_700_000_060_000,
        body: Some(peer_envelope::Body::Decision(decision)),
    };
    let signed = Signed {
        payload: envelope.encode_to_vec(),
        key_id: vec![0xAA; 32],
        signature: vec![0xBB; 64 + 3309],
    };

    let wire = signed.encode_to_vec();
    let decoded = Signed::decode(wire.as_slice()).unwrap();
    assert_eq!(decoded, signed);
    let env = PeerEnvelope::decode(decoded.payload.as_slice()).unwrap();
    assert_eq!(env, envelope);
    let Some(peer_envelope::Body::Decision(d)) = env.body else {
        panic!("expected decision body");
    };
    let origin = d.origin.unwrap();
    assert_eq!(
        DecisionBody::decode(origin.payload.as_slice()).unwrap(),
        body
    );
}

#[test]
fn empty_heartbeat_stays_valid_and_decodes_without_report() {
    // A request without report (older clients) is the empty message.
    let empty = HeartbeatRequest::default();
    assert!(empty.encode_to_vec().is_empty());
    let decoded = HeartbeatRequest::decode(&[][..]).unwrap();
    assert!(decoded.report.is_none());
    assert!(!decoded.enforcer_unreachable);
}

#[test]
fn heartbeat_with_enforcer_report_roundtrip() {
    let report = EnforcerReport {
        report_time_ms: 1_700_000_000_000,
        counters: Some(EnforcerCounters {
            immediate_blocked: 4,
            rejected_entries: 2,
            ..Default::default()
        }),
        state: Some(EnforcerState {
            backend: "nftables".into(),
            dry_run_active: true,
            list_version: 9,
            fallback_active: false,
            list_expired: true,
            dry_run_sources: vec![swarmblock_proto::v1::DryRunSource::Zone as i32],
        }),
        cases: vec![EnforcerCase {
            kind: CaseKind::Cut as i32,
            target: Some(IpPrefix {
                addr: vec![192, 0, 2, 0],
                prefix_len: 24,
            }),
            decision_id: vec![3; 16],
            time_ms: 1_700_000_000_000,
        }],
    };
    let req = HeartbeatRequest {
        report: Some(report),
        enforcer_unreachable: false,
    };
    let decoded = HeartbeatRequest::decode(req.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, req);
    assert_eq!(decoded.report.unwrap().cases[0].kind, CaseKind::Cut as i32);
}

#[test]
fn unreachable_flag_roundtrip_without_report() {
    let req = HeartbeatRequest {
        report: None,
        enforcer_unreachable: true,
    };
    let decoded = HeartbeatRequest::decode(req.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, req);
}
