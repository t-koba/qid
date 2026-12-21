use super::validate_capport_session;
use qid_core::Session;

fn session() -> Session {
    Session {
        id: "session-1".to_string(),
        realm_id: "realm-a".to_string(),
        user_id: "user-1".to_string(),
        auth_time: 90,
        acr: None,
        amr: Vec::new(),
        idle_expires_at: 200,
        absolute_expires_at: 300,
        revoked: false,
        created_at: 80,
        cnf: None,
    }
}

#[test]
fn capport_validation_accepts_an_active_same_realm_session() {
    assert!(validate_capport_session(&session(), "realm-a", 100).is_ok());
}

#[test]
fn capport_validation_rejects_foreign_realm_revoked_and_expired_sessions() {
    let mut other = session();
    other.realm_id = "realm-b".to_string();
    assert!(validate_capport_session(&other, "realm-a", 100).is_err());

    let mut revoked = session();
    revoked.revoked = true;
    assert!(validate_capport_session(&revoked, "realm-a", 100).is_err());

    let mut idle = session();
    idle.idle_expires_at = 99;
    assert!(validate_capport_session(&idle, "realm-a", 100).is_err());

    let mut absolute = session();
    absolute.absolute_expires_at = 99;
    assert!(validate_capport_session(&absolute, "realm-a", 100).is_err());
}
