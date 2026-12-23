use super::*;

#[test]
fn realm_trust_and_ceremonies_do_not_leak_between_services() -> anyhow::Result<()> {
    use qid_session::webauthn::{WebAuthnService, WebAuthnState};
    let a = Pki::new("pinned-root")?;
    let b = Pki::new("valid")?;
    let policy_a = a.policy()?;
    let policy_b = b.policy()?;
    let service_a = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?
        .with_attestation(Some(&policy_a));
    let service_b = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?
        .with_attestation(Some(&policy_b));
    let state = WebAuthnState::new();
    let options = service_a.start_registration(&state, "a", "alice", "alice", "Alice")?;
    service_b.start_registration(&state, "b", "alice", "alice", "Alice")?;
    let response = a.response(&json!({"challenge": options}), "valid")?["response"].clone();
    assert!(
        service_b
            .finish_registration(&state, "b", "alice", response.clone())
            .is_err()
    );
    assert!(
        service_a
            .finish_registration(&state, "a", "alice", response)
            .is_ok()
    );
    Ok(())
}
