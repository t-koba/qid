use super::*;
use base64::engine::general_purpose::STANDARD;
use qid_core::config::PackedAttestationPolicy;

#[test]
fn attestation_configuration_is_validated_not_silently_ignored() -> anyhow::Result<()> {
    let pki = Pki::new("valid")?;
    let policy = pki.policy()?;
    assert!(policy.validate(true).is_ok());
    assert!(policy.validate(false).is_err());
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.attestation = Some(policy.clone());
    config.validate()?;
    config.realms[0].authentication.passkeys.enabled = false;
    assert!(config.validate().is_err());
    let duplicate = format!(
        r#"{{"metadata":{{"not_before":1,"expires_at":2,"models":{{"{MODEL}":{{"status":"allowed","roots":[]}},"{MODEL}":{{"status":"blocked","roots":[]}}}}}}}}"#
    );
    assert!(serde_json::from_str::<PackedAttestationPolicy>(&duplicate).is_err());
    for case in [
        "empty",
        "times",
        "id",
        "alias",
        "uppercase",
        "roots",
        "der",
        "trailing-der",
        "base64",
        "limit",
        "models",
        "root-count",
        "root-size",
    ] {
        let mut p = policy.clone();
        match case {
            "empty" => p.metadata.models.clear(),
            "times" => p.metadata.not_before = p.metadata.expires_at,
            "id" | "alias" => {
                let model = p.metadata.models.remove(MODEL).context("model")?;
                p.metadata.models.insert(
                    if case == "id" {
                        "111"
                    } else {
                        "11111111111111111111111111111111"
                    }
                    .into(),
                    model,
                );
            }
            "roots" => p
                .metadata
                .models
                .get_mut(MODEL)
                .context("model")?
                .roots
                .clear(),
            "der" | "base64" => {
                p.metadata.models.get_mut(MODEL).context("model")?.roots = vec![if case == "der" {
                    STANDARD.encode(b"not DER")
                } else {
                    "!".into()
                }]
            }
            "trailing-der" => {
                let mut der = pki.root.clone();
                der.push(0);
                p.metadata.models.get_mut(MODEL).context("model")?.roots =
                    vec![STANDARD.encode(der)];
            }
            "limit" => p.limits.certificates = 0,
            "models" => {
                p.limits.models = 1;
                p.metadata.models.insert(
                    "22222222-2222-2222-2222-222222222222".into(),
                    p.metadata.models[MODEL].clone(),
                );
            }
            "uppercase" => {
                p.metadata.models.insert(
                    "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA".into(),
                    p.metadata.models[MODEL].clone(),
                );
            }
            "root-count" => {
                p.metadata
                    .models
                    .get_mut(MODEL)
                    .context("model")?
                    .roots
                    .push(STANDARD.encode(&pki.root));
                p.limits.roots_per_model = 1;
            }
            "root-size" => p.limits.certificate_bytes = 1,
            _ => unreachable!(),
        }
        assert!(p.validate(true).is_err(), "{case}");
    }
    let mut json = serde_json::to_value(
        json!({"metadata": {"not_before": 1, "expires_at": 2, "models": {MODEL: {"status": "unknown", "roots": []}}}}),
    )?;
    assert!(serde_json::from_value::<PackedAttestationPolicy>(json.clone()).is_err());
    json["metadata"]["models"][MODEL]["status"] = "allowed".into();
    json["fetch_url"] = "https://example.invalid".into();
    assert!(serde_json::from_value::<PackedAttestationPolicy>(json).is_err());
    Ok(())
}

#[test]
fn metadata_that_expires_between_start_and_finish_cannot_enroll() -> anyhow::Result<()> {
    use qid_session::webauthn::{WebAuthnService, WebAuthnState};
    let pki = Pki::new("valid")?;
    let mut policy = pki.policy()?;
    let state = WebAuthnState::new();
    let service = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?
        .with_attestation(Some(&policy));
    let options = service.start_registration(&state, "corp", "alice", "alice", "Alice")?;
    let response = pki.response(&json!({"challenge": options}), "valid")?["response"].clone();
    // Deterministically advance the metadata boundary, not the wall clock. No
    // sleep or start-time cached trust: the service is rebuilt on each request.
    policy.metadata.expires_at = qid_core::util::now_seconds();
    let service = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?
        .with_attestation(Some(&policy));
    assert!(
        service
            .finish_registration(&state, "corp", "alice", response.clone())
            .is_err()
    );
    policy.metadata.expires_at = 4102444800;
    let service = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?
        .with_attestation(Some(&policy));
    let error = service
        .finish_registration(&state, "corp", "alice", response)
        .err()
        .context("consumed ceremony")?;
    assert!(error.message().contains("no registration in progress"));
    Ok(())
}

#[test]
fn self_attestation_fixture_is_valid_without_required_trust() -> anyhow::Result<()> {
    use qid_session::webauthn::{WebAuthnService, WebAuthnState};
    let pki = Pki::new("valid")?;
    let service = WebAuthnService::new("id.example.com", "qid", "https://id.example.com")?;
    let state = WebAuthnState::new();
    let options = service.start_registration(&state, "corp", "alice", "alice", "Alice")?;
    let response = pki.response(&json!({"challenge": options}), "self")?["response"].clone();
    assert!(
        service
            .finish_registration(&state, "corp", "alice", response)
            .is_ok()
    );
    Ok(())
}
