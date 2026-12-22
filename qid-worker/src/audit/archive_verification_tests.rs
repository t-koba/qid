use super::evidence::verify_audit_evidence_archive;
use super::types::*;
use super::worm::ArchiveEventOrder;
use crate::hex_sha256;
use qid_core::models::AuditEvent;
use qid_observability::audit::{AuditExportOptions, export_jsonl};

fn event(realm: Option<&str>, index: u64, parent: Option<&AuditEvent>) -> AuditEvent {
    AuditEvent {
        id: format!("event-{index}"),
        realm_id: realm.map(str::to_owned),
        actor: "worker".into(),
        action: "test".into(),
        target_type: "realm".into(),
        target_id: realm.unwrap_or("global").into(),
        reason: "test archive".into(),
        metadata_json: serde_json::json!({}),
        created_at: index,
        previous_hash: None,
        event_hash: None,
    }
    .with_chain_hashes(parent.and_then(|event| event.event_hash.clone()))
}

fn evidence(
    events: &[AuditEvent],
    realm: Option<&str>,
    order: ArchiveEventOrder,
) -> (AuditEvidenceManifest, Vec<u8>) {
    let body = export_jsonl(events, &AuditExportOptions::default())
        .unwrap()
        .into_bytes();
    let (head, tail) = events.first().zip(events.last()).unwrap();
    let (first, last) = match order {
        ArchiveEventOrder::OldestFirst => (head, tail),
        ArchiveEventOrder::NewestFirst => (tail, head),
    };
    let manifest = AuditEvidenceManifest {
        schema_version: AuditEvidenceManifest::SCHEMA_VERSION.into(),
        realm_id: realm.map(str::to_owned),
        generated_at: 2000,
        event_count: events.len(),
        first_event_id: Some(first.id.clone()),
        last_event_id: Some(last.id.clone()),
        first_event_hash: first.event_hash.clone(),
        last_event_hash: last.event_hash.clone(),
        body_sha256: hex_sha256(&body),
        body_key: "archive.jsonl".into(),
        timestamp: None,
    };
    (manifest, body)
}

#[test]
fn verifies_newest_thousand_events_without_genesis() {
    let realm = Some("corp");
    let mut chain = Vec::new();
    for index in 0..=1_000 {
        chain.push(event(realm, index, chain.last()));
    }
    let omitted = chain.remove(0);
    assert!(chain[0].previous_hash.is_some());
    assert_eq!(chain[0].previous_hash, omitted.event_hash);
    chain.reverse();
    let (manifest, body) = evidence(&chain, realm, ArchiveEventOrder::NewestFirst);
    let report = verify_audit_evidence_archive(&manifest, &body);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.event_count, 1_000);
    assert_eq!(report.first_event_id.as_deref(), Some("event-1"));
    assert_eq!(report.last_event_id.as_deref(), Some("event-1000"));
}

#[test]
fn verifies_oldest_first_retention_segment() {
    let realm = Some("corp");
    let outside = event(realm, 0, None);
    let first = event(realm, 1, Some(&outside));
    let last = event(realm, 2, Some(&first));
    let (mut manifest, body) = evidence(&[first, last], realm, ArchiveEventOrder::OldestFirst);
    let report = verify_audit_evidence_archive(&manifest, &body);
    assert!(report.valid, "{report:?}");
    manifest.event_count += 1;
    assert_eq!(
        verify_audit_evidence_archive(&manifest, &body)
            .error
            .as_deref(),
        Some("event_count mismatch")
    );
}

#[test]
fn verifies_interleaved_streams_and_checks_body_endpoints_in_both_orders() {
    let a = event(Some("a"), 0, None);
    let b = event(Some("b"), 1, None);
    let global_outside = event(None, 2, None);
    let global = event(None, 3, Some(&global_outside));
    let a_tip = event(Some("a"), 4, Some(&a));
    let b_tip = event(Some("b"), 5, Some(&b));
    let global_tip = event(None, 6, Some(&global));
    let mut events = [a, b, global, a_tip, b_tip, global_tip];
    for order in [
        ArchiveEventOrder::OldestFirst,
        ArchiveEventOrder::NewestFirst,
    ] {
        let (mut manifest, body) = evidence(&events, None, order);
        let report = verify_audit_evidence_archive(&manifest, &body);
        assert!(report.valid, "{report:?}");
        assert_eq!(report.first_event_id.as_deref(), Some("event-0"));
        assert_eq!(report.last_event_id.as_deref(), Some("event-6"));

        // An interior event is not a valid bound, even if its ID and hash match.
        manifest.first_event_id = Some(events[1].id.clone());
        manifest.first_event_hash = events[1].event_hash.clone();
        assert_eq!(
            verify_audit_evidence_archive(&manifest, &body)
                .error
                .as_deref(),
            Some("manifest chain boundary mismatch")
        );
        events.reverse();
    }
}

#[test]
fn rejects_invalid_segments_even_when_digest_count_and_bounds_match() {
    let realm = Some("a");
    let first = event(realm, 0, None);
    let second = event(realm, 1, Some(&first));
    let unrelated = event(realm, 2, None);
    let other_realm = event(Some("b"), 3, None);
    let mut missing_hash = second.clone();
    missing_hash.event_hash = None;
    let mut duplicate_hash = other_realm;
    duplicate_hash.event_hash = first.event_hash.clone();
    let mut cycle_head = second.clone();
    let cycle_tail = event(realm, 4, Some(&cycle_head));
    cycle_head.previous_hash = cycle_tail.event_hash.clone();

    for (label, events) in [
        ("missing hash", vec![first.clone(), missing_hash]),
        ("duplicate hash", vec![first.clone(), duplicate_hash]),
        (
            "broken link",
            vec![
                first.clone(),
                second.clone(),
                event(realm, 5, Some(&unrelated)),
            ],
        ),
        (
            "fork",
            vec![first.clone(), second, event(realm, 5, Some(&first))],
        ),
        (
            "fork at omitted predecessor",
            vec![
                event(realm, 5, Some(&unrelated)),
                event(Some("b"), 6, Some(&unrelated)),
            ],
        ),
        ("disconnected roots", vec![first.clone(), unrelated]),
        (
            "cross-stream link",
            vec![first.clone(), event(Some("b"), 5, Some(&first))],
        ),
        ("disconnected cycle", vec![first, cycle_head, cycle_tail]),
    ] {
        let (manifest, body) = evidence(&events, None, ArchiveEventOrder::OldestFirst);
        let report = verify_audit_evidence_archive(&manifest, &body);
        assert!(!report.valid, "accepted {label}");
        assert_eq!(
            report.error.as_deref(),
            Some("audit export chain is not contiguous"),
            "{label}"
        );
    }
}
