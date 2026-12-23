use super::*;

#[test]
fn risk_events_are_scoped_to_the_requested_realm() {
    let suffix = ulid::Ulid::new().to_string();
    let realm = format!("realm-{suffix}");
    let other_realm = format!("other-realm-{suffix}");
    let mine = format!("mine-{suffix}");
    let other = format!("other-{suffix}");
    record_risk_event(RiskEventRecord {
        realm_id: realm.clone(),
        eval_id: mine.clone(),
        score: 20,
        labels: vec!["mine".to_string()],
        outcome: RiskOutcome::Allow,
        subject: Some("my-subject".to_string()),
        created_at: 2,
    });
    record_risk_event(RiskEventRecord {
        realm_id: other_realm.clone(),
        eval_id: other.clone(),
        score: 75,
        labels: vec!["other".to_string()],
        outcome: RiskOutcome::StepUp,
        subject: Some("other-subject".to_string()),
        created_at: 1,
    });

    let mine_events = risk_events(&realm);
    assert!(mine_events.iter().any(|event| event.eval_id == mine));
    assert!(!mine_events.iter().any(|event| event.eval_id == other));

    let other_events = risk_events(&other_realm);
    assert!(other_events.iter().any(|event| event.eval_id == other));
    assert!(!other_events.iter().any(|event| event.eval_id == mine));
}
