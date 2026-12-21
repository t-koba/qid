use super::*;

#[test]
fn progressive_profile_ids_distinguish_concatenation_collisions() {
    assert_eq!(
        progressive_profile_id("team_blue", "person"),
        "9:team_blueperson"
    );
    assert_eq!(
        progressive_profile_id("team", "blue_person"),
        "4:teamblue_person"
    );
    assert_ne!(
        progressive_profile_id("team_blue", "person"),
        progressive_profile_id("team", "blue_person"),
    );
    assert_eq!(progressive_profile_id("é:", "user"), "3:é:user");
}

#[test]
fn progressive_profile_requires_missing_fields_verification_and_terms() {
    let plan = progressive_profile_plan(&ProgressiveProfileRequest {
        user_id: "user-1".to_string(),
        profile: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@example.com".to_string()),
            ),
            (
                "phone".to_string(),
                serde_json::Value::String(String::new()),
            ),
        ]),
        required_fields: vec![
            "email".to_string(),
            "phone".to_string(),
            "given_name".to_string(),
        ],
        email_verified: false,
        phone_verified: false,
        accepted_terms_version: Some("2026-01".to_string()),
        required_terms_version: Some("2026-06".to_string()),
    });

    assert_eq!(plan.missing_fields, vec!["given_name", "phone"]);
    assert_eq!(
        plan.verification_required,
        vec![VerificationChannel::Email, VerificationChannel::Phone]
    );
    assert!(plan.terms_acceptance_required);
    assert!(!plan.complete);
}

#[test]
fn consent_evaluation_releases_only_consented_sensitive_claims() {
    let evaluation = evaluate_consent(&ConsentEvaluationRequest {
        user_id: Some("user-1".to_string()),
        client_id: "mobile-app".to_string(),
        requested_claims: vec!["sub".to_string(), "email".to_string(), "phone".to_string()],
        granted_claims: vec!["email".to_string()],
        sensitive_claims: vec!["email".to_string(), "phone".to_string()],
    });

    assert_eq!(evaluation.released_claims, vec!["email", "sub"]);
    assert_eq!(evaluation.denied_claims, vec!["phone"]);
    assert!(evaluation.consent_required);
}
