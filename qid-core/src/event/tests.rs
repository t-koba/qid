use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn unsubscribe_prevents_future_callbacks() {
    let bus = MemoryEventBus::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let id = bus.subscribe(move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
    });

    bus.publish(Event {
        kind: EventKind::SessionRevoked,
        realm_id: None,
        tenant_id: None,
        payload: serde_json::Value::Null,
        timestamp: 1,
    });
    assert!(bus.unsubscribe(id));
    assert!(!bus.unsubscribe(id));
    bus.publish(Event {
        kind: EventKind::SessionRevoked,
        realm_id: None,
        tenant_id: None,
        payload: serde_json::Value::Null,
        timestamp: 2,
    });

    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn pep_decision_records_are_filtered_by_realm() {
    let record = |decision_id: &str, realm: &str| PepDecisionRecord {
        decision_id: decision_id.to_string(),
        realm: realm.to_string(),
        decision: "allow".to_string(),
        policy_id: Some("policy-1".to_string()),
        policy_tags: vec!["risk:baseline".to_string()],
        request_id: Some("req-1".to_string()),
        created_at: 7,
    };
    record_pep_decision(record("pep-record-a", "pep-record-realm-a"));
    record_pep_decision(record("pep-record-b", "pep-record-realm-b"));

    let realm_a = pep_decisions("pep-record-realm-a");
    assert!(realm_a.iter().any(|r| r.decision_id == "pep-record-a"));
    assert!(!realm_a.iter().any(|r| r.decision_id == "pep-record-b"));

    // A busy realm evicts only its own oldest entries: the quiet
    // realm's record survives past the per-realm cap.
    record_pep_decision(record("pep-record-quiet", "pep-record-quiet-realm"));
    for i in 0..(PEP_DECISION_RECORD_LIMIT + 5) {
        record_pep_decision(record(
            &format!("pep-record-busy-{i}"),
            "pep-record-realm-a",
        ));
    }
    let quiet = pep_decisions("pep-record-quiet-realm");
    assert!(quiet.iter().any(|r| r.decision_id == "pep-record-quiet"));
    let busy = pep_decisions("pep-record-realm-a");
    assert_eq!(busy.len(), PEP_DECISION_RECORD_LIMIT);
    assert!(!busy.iter().any(|r| r.decision_id == "pep-record-a"));
}
