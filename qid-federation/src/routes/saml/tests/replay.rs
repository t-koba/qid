use super::*;

#[test]
fn acs_replay_survives_through_skew_acceptance_window() {
    // Nominal expiry 1100 with 60s skew: acceptance at 1099 records, and an
    // identical presentation at 1102 still validates (within skew) so it
    // must still be rejected as replay even though raw expiry has passed.
    let audience = "https://id.example.com/realms/corp";
    let acs_url = "https://id.example.com/federation/corp/saml/acs";
    let provider = provider();
    let unsigned = response_with_conditions(
        &format!(
            r#"<saml:Conditions NotBefore="1000" NotOnOrAfter="1100"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#
        ),
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1100""#,
        "",
    );
    let signed = sign_response(&unsigned);
    let first = validate_saml_acs_response(&signed, &provider, audience, acs_url, 1_099, 60)
        .expect("presentation before nominal expiry must validate");
    assert_eq!(first.expires_at, 1_100);
    let inner = std::sync::Arc::new(ManualClockCache::new(1_099));
    let cache = qid_core::cache::DpopState::with_cache(inner.clone());
    record_saml_acs_replay(&cache, "corp", &provider.id, &first, 1_099, 60)
        .expect("first presentation must record");
    inner.advance(1_102);
    let second = validate_saml_acs_response(&signed, &provider, audience, acs_url, 1_102, 60)
        .expect("identical response within skew must still validate");
    let err = record_saml_acs_replay(&cache, "corp", &provider.id, &second, 1_102, 60).unwrap_err();
    assert!(err.message().contains("already been used"));
}

#[test]
fn acs_replay_detects_same_assertion_under_new_response_id() {
    let signed = signed_response_with_extra_condition("<saml:OneTimeUse/>");
    let first =
        validate_test_response(&signed).expect("first presentation with OneTimeUse must validate");
    let cache = qid_core::cache::DpopState::new();
    record_saml_acs_replay(&cache, "corp", &provider().id, &first, 1_700_000_000, 60)
        .expect("first presentation must record");
    // Same signed assertion, only the unsigned Response ID relabelled.
    let relabelled = signed.replace("ID=\"resp-1\"", "ID=\"resp-2\"");
    let second = validate_test_response(&relabelled)
        .expect("relabelled response still validates the same assertion");
    assert_eq!(second.assertion_id, first.assertion_id);
    assert_ne!(second.response_id, first.response_id);
    let err = record_saml_acs_replay(&cache, "corp", &provider().id, &second, 1_700_000_000, 60)
        .unwrap_err();
    assert!(err.message().contains("already been used"));
}
