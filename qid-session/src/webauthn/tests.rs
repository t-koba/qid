use super::*;

#[test]
fn webauthn_state_discoverable_auth_remove_nonexistent_fails() {
    let state = WebAuthnState::new();
    assert!(
        state
            .remove_disc_auth("realm-1", "disc_0000000000000001")
            .is_err()
    );
}

#[test]
fn webauthn_discoverable_ceremony_id_format() {
    let ceremony_id = format!("disc_{:016x}", 42u64);
    assert!(ceremony_id.starts_with("disc_"));
    assert_eq!(ceremony_id.len(), "disc_".len() + 16);
}

#[test]
fn webauthn_state_isolation_between_ceremony_types() {
    let state = WebAuthnState::new();

    let reg = state.reg.lock().unwrap();
    let auth = state.auth.lock().unwrap();
    drop(reg);
    drop(auth);

    let disc_map = state.disc_auth.lock().unwrap();
    assert_eq!(disc_map.entries("realm-1"), 0);
    drop(disc_map);
}

#[test]
fn user_verification_options_follow_the_realm_policy() {
    let state = WebAuthnState::new();
    let credential = WebAuthnCredential {
        id: "cred".to_string(),
        user_id: "alice".to_string(),
        credential_id: vec![1, 2, 3],
        public_key: vec![],
        counter: 0,
        aaguid: vec![],
        device_name: None,
        created_at: 0,
    };
    for (required, expected) in [(false, "preferred"), (true, "required")] {
        let service = WebAuthnService::new("example.com", "Example", "https://example.com")
            .unwrap()
            .with_user_verification_required(required);
        let registration = service
            .start_registration(&state, "realm", "alice", "alice@example.com", "Alice")
            .unwrap();
        assert_eq!(
            registration["authenticatorSelection"]["userVerification"], expected,
            "registration required={required}"
        );
        let authentication = service
            .start_authentication(&state, "realm", "alice", std::slice::from_ref(&credential))
            .unwrap();
        assert_eq!(
            authentication["userVerification"], expected,
            "authentication required={required}"
        );
        let discoverable = service
            .start_discoverable_authentication(&state, "realm", &format!("disc-{required}"))
            .unwrap();
        assert_eq!(
            discoverable["userVerification"], expected,
            "discoverable required={required}"
        );
    }
}

#[test]
fn user_verified_flag_and_required_gate() {
    let mut data = vec![0u8; 32];
    data.push(0x41);
    assert!(!authenticator_data_user_verified(&data));
    data[32] = 0x45;
    assert!(authenticator_data_user_verified(&data));
    assert!(!authenticator_data_user_verified(&data[..32]));

    let relaxed = WebAuthnService::new("example.com", "Example", "https://example.com").unwrap();
    data[32] = 0x41;
    relaxed.require_user_verified(&data).unwrap();
    let required = WebAuthnService::new("example.com", "Example", "https://example.com")
        .unwrap()
        .with_user_verification_required(true);
    assert!(required.require_user_verified(&data).is_err());
    data[32] = 0x45;
    required.require_user_verified(&data).unwrap();
}

#[test]
fn ceremonies_are_scoped_to_their_realm() {
    let state = WebAuthnState::new();
    let service = WebAuthnService::new("example.com", "Example", "https://example.com").unwrap();
    service
        .start_discoverable_authentication(&state, "realm-1", "ceremony-1")
        .unwrap();

    assert!(state.remove_disc_auth("realm-2", "ceremony-1").is_err());
    assert!(state.remove_disc_auth("realm-1", "ceremony-1").is_ok());
}

#[test]
fn abandoned_ceremonies_are_bounded_per_realm() {
    let state = WebAuthnState::new();
    let service = WebAuthnService::new("example.com", "Example", "https://example.com").unwrap();
    for index in 0..(MAX_CEREMONY_ENTRIES_PER_REALM + 10) {
        service
            .start_discoverable_authentication(&state, "realm-1", &format!("ceremony-{index}"))
            .unwrap();
    }

    assert_eq!(
        state.disc_auth.lock().unwrap().entries("realm-1"),
        MAX_CEREMONY_ENTRIES_PER_REALM
    );
}

#[test]
fn a_ceremony_older_than_the_challenge_lifetime_is_refused() {
    let now = 1_000;
    let mut map = CeremonyMap::default();
    map.insert("realm-1", "ceremony-1", Challenge::new().unwrap(), now);
    assert!(
        map.remove("realm-1", "ceremony-1", now + CHALLENGE_MAX_AGE_SECS - 1)
            .is_some()
    );

    let mut map = CeremonyMap::default();
    map.insert("realm-1", "ceremony-2", Challenge::new().unwrap(), now);
    assert!(
        map.remove("realm-1", "ceremony-2", now + CHALLENGE_MAX_AGE_SECS)
            .is_none()
    );
}

#[test]
fn expired_ceremonies_are_dropped_when_a_new_one_starts() {
    let mut map = CeremonyMap::default();
    map.insert("realm-1", "old", Challenge::new().unwrap(), 1_000);
    map.insert(
        "realm-1",
        "new",
        Challenge::new().unwrap(),
        1_000 + CHALLENGE_MAX_AGE_SECS,
    );

    assert_eq!(map.entries("realm-1"), 1);
}

#[test]
fn wired_service_rejects_plain_http_and_cross_site_origins() {
    assert!(WebAuthnService::new("example.com", "Example", "http://example.com").is_err());
    assert!(WebAuthnService::new("example.com", "Example", "https://evil.example.net").is_err());
}

#[test]
fn wired_service_accepts_localhost_http_and_scoped_subdomain() {
    assert!(WebAuthnService::new("localhost", "Example", "http://localhost:5173").is_ok());
    assert!(WebAuthnService::new("example.com", "Example", "https://login.example.com").is_ok());
}

#[test]
fn registration_options_include_rs256() {
    let service = WebAuthnService::new("example.com", "Example", "https://example.com").unwrap();
    let state = WebAuthnState::new();
    let options = service
        .start_registration(&state, "realm-1", "user-1", "a@example.com", "Alice")
        .unwrap();
    let params = options["pubKeyCredParams"].as_array().unwrap();
    assert!(params.iter().any(|p| p["alg"] == COSE_RS256));
}

#[test]
fn discoverable_user_handle_matches_stable_handle() {
    let user_id = "user-1";
    let user_handle = stable_user_handle(user_id);
    let expected = sha2::Sha256::digest(user_id.as_bytes());
    assert_eq!(user_handle, expected[..16]);
}
