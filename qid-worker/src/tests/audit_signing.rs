use super::*;
use crate::{audit::*, test_support::with_repo, tests::InMemoryWormArchive};
use p256::ecdsa::{SigningKey, signature::Signer};
use qid_core::{
    config::{QidConfig, SignerConfig},
    models::{AuditEvent, AuditRetentionConfig},
};
use qid_crypto::keyring::{RemoteSignerHealth, RemoteSigningRequest, RemoteSigningResponse};
use qid_storage::AuditRepository;
use serde_json::json;

fn test_key(kid: &str, fixture: u8) -> (SigningKey, Jwk) {
    let signing = SigningKey::from_slice(&[fixture; 32]).unwrap();
    let point = signing.verifying_key().to_sec1_point(false);
    let jwk = serde_json::from_value(json!({
        "kid": kid,
        "alg": "ES256",
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    }))
    .unwrap();
    (signing, jwk)
}

fn ring(kid: &str, realm: Option<&str>) -> KeyringConfig {
    let (_, jwk) = test_key(kid, 1);
    KeyringConfig {
        name: kid.to_string(),
        realm_id: realm.map(str::to_owned),
        purposes: vec![PURPOSE.to_string()],
        signer: SignerConfig {
            r#type: "kms".into(),
            uri: Some(format!("aws-kms://alias/{kid}")),
            public_jwk: Some(serde_json::to_value(jwk).unwrap()),
            ..Default::default()
        },
        rotation: Default::default(),
    }
}

#[test]
fn audit_key_selection_prefers_the_exact_realm_and_requires_a_unique_fallback() {
    let global = ring("global-audit", None);
    let bank = ring("bank-audit", Some("bank"));
    let mut token = ring("token", Some("bank"));
    token.purposes = vec!["oidc_token".into()];
    assert!(
        connect_audit_manifest_signer(&[token], Some("bank"))
            .unwrap()
            .is_none()
    );
    for (realm, expected) in [
        (Some("bank"), "bank-audit"),
        (Some("corp"), "global-audit"),
        (None, "global-audit"),
    ] {
        let selected = select_audit_signing_key(&[global.clone(), bank.clone()], realm)
            .unwrap()
            .unwrap();
        assert_eq!(selected.jwk.kid, expected);
    }
    for realm in [None, Some("corp")] {
        assert!(select_audit_signing_key(std::slice::from_ref(&bank), realm).is_err());
    }
    let ambiguous_globals = [global.clone(), ring("second-global", None), bank.clone()];
    for realm in [None, Some("corp")] {
        assert!(select_audit_signing_key(&ambiguous_globals, realm).is_err());
    }
    assert_eq!(
        select_audit_signing_key(&ambiguous_globals, Some("bank"))
            .unwrap()
            .unwrap()
            .jwk
            .kid,
        "bank-audit"
    );
    assert!(
        select_audit_signing_key(
            &[global, bank.clone(), ring("second-bank", Some("bank"))],
            Some("bank")
        )
        .is_err()
    );

    #[cfg(not(feature = "aws-kms-signer"))]
    assert!(
        matches!(connect_audit_manifest_signer(&[bank], Some("bank")), Err(err) if err.to_string().contains("requires qid-worker built with the aws-kms-signer feature"))
    );
}

#[test]
fn audit_key_selection_rejects_unusable_keys_without_falling_back() {
    let exact = ring("bank-audit", Some("bank"));
    let global = ring("global-audit", None);
    let mut mixed = exact.clone();
    mixed.purposes.push("oidc_token".into());
    let mut invalid = vec![mixed];
    for provider in ["local", "hsm", "pkcs11"] {
        let mut unsupported = exact.clone();
        unsupported.signer.r#type = provider.into();
        invalid.push(unsupported);
    }
    for uri in [
        None,
        Some("aws-kms://"),
        Some("kms://alias/bank"),
        Some("gcp-kms://bank"),
    ] {
        let mut unsupported = exact.clone();
        unsupported.signer.uri = uri.map(str::to_owned);
        invalid.push(unsupported);
    }
    for (member, value) in [
        ("alg", json!("EdDSA")),
        ("kid", json!("not-bank-audit")),
        ("x", json!("")),
        ("use", json!("enc")),
    ] {
        let mut unsupported = exact.clone();
        unsupported.signer.public_jwk.as_mut().unwrap()[member] = value;
        invalid.push(unsupported);
    }
    let mut off_curve = exact.clone();
    for member in ["x", "y"] {
        off_curve.signer.public_jwk.as_mut().unwrap()[member] =
            json!(URL_SAFE_NO_PAD.encode([0; 32]));
    }
    invalid.push(off_curve);
    for ring in invalid {
        assert!(
            select_audit_signing_key(&[global.clone(), ring.clone()], Some("bank")).is_err(),
            "{ring:?}"
        );
    }
}

#[test]
fn audit_key_selection_validates_only_the_selected_ring() {
    let exact = ring("bank-audit", Some("bank"));
    let global = ring("global-audit", None);

    // An invalid global must not downgrade an exact realm match.
    let mut invalid_global = ring("global-audit", None);
    invalid_global.signer.uri = Some("gcp-kms://bank".into());
    assert_eq!(
        select_audit_signing_key(&[exact.clone(), invalid_global.clone()], Some("bank"))
            .unwrap()
            .unwrap()
            .jwk
            .kid,
        "bank-audit"
    );

    // Ambiguous globals must not downgrade an exact realm match.
    let ambiguous_globals = vec![
        ring("global-audit", None),
        ring("second-global", None),
        exact.clone(),
    ];
    assert_eq!(
        select_audit_signing_key(&ambiguous_globals, Some("bank"))
            .unwrap()
            .unwrap()
            .jwk
            .kid,
        "bank-audit"
    );

    // An invalid other-realm key is unselected and must not alter either an
    // exact match or a global fallback.
    let mut invalid_other = ring("other-audit", Some("other"));
    invalid_other.signer.r#type = "local".into();
    assert_eq!(
        select_audit_signing_key(&[exact.clone(), invalid_other.clone()], Some("bank"))
            .unwrap()
            .unwrap()
            .jwk
            .kid,
        "bank-audit"
    );
    assert_eq!(
        select_audit_signing_key(&[global.clone(), invalid_other], Some("corp"))
            .unwrap()
            .unwrap()
            .jwk
            .kid,
        "global-audit"
    );

    // Falling back still validates the selected global key.
    assert!(select_audit_signing_key(&[invalid_global], Some("corp")).is_err());
    let mut mixed_global = ring("global-audit", None);
    mixed_global.purposes.push("oidc_token".into());
    assert!(select_audit_signing_key(&[mixed_global], Some("corp")).is_err());

    // Audit rings without an applicable key fail closed; only zero audit
    // rings preserves unsigned behavior.
    assert!(select_audit_signing_key(std::slice::from_ref(&exact), None).is_err());
    assert!(
        select_audit_signing_key(&[exact.clone(), ring("other-audit", Some("other"))], None)
            .is_err()
    );
    assert!(
        select_audit_signing_key(&[], Some("bank"))
            .unwrap()
            .is_none()
    );
    assert!(select_audit_signing_key(&[], None).unwrap().is_none());
    // Other-realm-only rings never apply to an unrelated realm archive.
    assert!(select_audit_signing_key(&[ring("other-audit", Some("other"))], Some("bank")).is_err());
}

#[test]
fn pinned_audit_jwk_rejects_private_and_incompatible_members() {
    let (_, pin) = test_key("audit", 1);
    let value = serde_json::to_value(&pin).unwrap();
    // A clean public pin parses.
    parse_pinned_audit_jwk(&serde_json::to_vec(&value).unwrap()).unwrap();

    // Private members are silently ignored by `Jwk`, so the strict pin parser
    // must reject them before verification, even when the member is null.
    let mut null_private = value.clone();
    null_private["d"] = serde_json::Value::Null;
    assert!(parse_pinned_audit_jwk(&serde_json::to_vec(&null_private).unwrap()).is_err());
    for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        let mut tainted = value.clone();
        tainted[member] = json!("cHJpdmF0ZQ");
        // Sanity: plain `Jwk` deserialization drops the private member.
        let lenient: Jwk = serde_json::from_value(tainted.clone()).unwrap();
        let _ = lenient;
        let err = parse_pinned_audit_jwk(&serde_json::to_vec(&tainted).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("private member"), "{member}: {err}");
    }

    let mut typed_hybrid = pin.clone();
    typed_hybrid.n = Some("ZXh0cmE".into());
    assert!(es256_verifying_key(&typed_hybrid).is_err());

    // Incompatible RSA members on an EC pin must be rejected before verification.
    for member in ["n", "e"] {
        let mut tainted = value.clone();
        tainted[member] = json!("ZXh0cmE");
        let err = parse_pinned_audit_jwk(&serde_json::to_vec(&tainted).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("incompatible member"), "{member}: {err}");
    }

    // An RSA pin carrying EC coordinates is likewise incompatible.
    let mut rsa = json!({
        "kty": "RSA",
        "kid": "audit",
        "alg": "RS256",
        "n": "ZXh0cmEtbW9kdWx1cw",
        "e": "QVFBQg",
        "x": "ZXh0cmE",
    });
    let err = parse_pinned_audit_jwk(&serde_json::to_vec(&rsa).unwrap())
        .unwrap_err()
        .to_string();
    assert!(err.contains("incompatible member"), "{err}");
    rsa.as_object_mut().unwrap().remove("x");
    // Without the EC extra the pin still fails as a non-ES256 key, but not as
    // silently accepted public material.
    assert!(parse_pinned_audit_jwk(&serde_json::to_vec(&rsa).unwrap()).is_err());
}

struct FakeAuditKms {
    signing: SigningKey,
    fail: bool,
}

impl RemoteSignerTransport for FakeAuditKms {
    fn sign(&self, request: RemoteSigningRequest) -> Result<RemoteSigningResponse, String> {
        assert_eq!(request.provider, RemoteSignerProvider::Kms);
        assert_eq!(request.algorithm, ES256);
        assert_eq!(request.key_id, "ha-audit");
        assert_eq!(
            request.endpoint.as_deref(),
            Some("aws-kms://alias/qid-ha-audit")
        );
        if self.fail {
            return Err("audit signing denied".into());
        }
        let signature: Signature = self.signing.sign(&request.signing_input);
        Ok(RemoteSigningResponse {
            key_id: request.key_id,
            algorithm: request.algorithm,
            signature: signature.to_bytes().to_vec(),
        })
    }

    fn health(&self, _: &RemoteSignerConfig) -> Result<RemoteSignerHealth, String> {
        unreachable!("audit archive signing does not require a transport health check")
    }
}

#[tokio::test]
async fn high_assurance_sample_audit_archive_uses_only_its_dedicated_key() {
    let mut config = QidConfig::from_file(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config/usecases/03-api-and-service-access/high-assurance-remote-signers.yaml"
    ))
    .unwrap();
    let (signing, audit_pin) = test_key("ha-audit", 1);
    let (_, oidc_pin) = test_key("ha-oidc", 2);
    for pin in [&audit_pin, &oidc_pin] {
        let ring = config
            .crypto
            .keyrings
            .iter_mut()
            .find(|ring| ring.name == pin.kid)
            .unwrap();
        let placeholder = ring.signer.public_jwk.as_mut().unwrap();
        placeholder["x"] = json!(pin.x);
        placeholder["y"] = json!(pin.y);
    }
    let key = select_audit_signing_key(&config.crypto.keyrings, Some("bank"))
        .unwrap()
        .unwrap();
    assert_eq!(key.jwk.kid, "ha-audit");
    let mut signer = AuditManifestSigner {
        key,
        transport: Box::new(FakeAuditKms {
            signing: signing.clone(),
            fail: true,
        }),
    };

    with_repo(async |repo, _| {
        repo.append_audit_event(&AuditEvent {
            id: "archive-me".into(),
            realm_id: Some("bank".into()),
            actor: "test".into(),
            action: "audit.test".into(),
            target_type: "audit".into(),
            target_id: "archive-me".into(),
            reason: "test".into(),
            metadata_json: json!({}),
            created_at: 1,
            previous_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();
        let config = AuditWormArchiveConfig {
            realm_id: Some("bank".into()),
            limit: 10,
            now_epoch: 2,
            include_metadata: true,
            actor: "worker".into(),
            reason: "scheduled archive".into(),
            record_audit_event: true,
            timestamp: None,
        };
        let archive = InMemoryWormArchive::default();
        let err = run_audit_worm_archive_job(&repo, &archive, config.clone(), Some(&signer))
            .await
            .unwrap_err();
        assert!(err.message().contains("audit signing denied"));
        assert!(archive.objects.borrow().is_empty());

        signer.transport = Box::new(FakeAuditKms {
            signing,
            fail: false,
        });
        let report = run_audit_worm_archive_job(&repo, &archive, config, Some(&signer))
            .await
            .unwrap();
        assert_eq!(report.status, AuditWormArchiveStatus::Archived);
        let sidecar = report.signature_object.unwrap();
        let events = repo
            .list_audit_events(Some(&"bank".into()), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "audit_worm.archive");
        assert_eq!(
            events[0].metadata_json["signature_location"],
            sidecar.location
        );
        {
            let objects = archive.objects.borrow();
            assert_eq!(objects.len(), 3);
            let manifest = &objects[&report.manifest_object.unwrap().key].body;
            let body = &objects[&report.body_object.unwrap().key].body;
            assert!(sidecar.key.ends_with(".manifest.jws"));
            assert_eq!(objects[&sidecar.key].content_type, "application/jose");
            let jws = std::str::from_utf8(&objects[&sidecar.key].body).unwrap();
            verify_audit_manifest_signature(manifest, jws, &audit_pin).unwrap();
            assert!(
                verify_audit_evidence_archive(&serde_json::from_slice(manifest).unwrap(), body)
                    .valid
            );
            assert!(verify_audit_manifest_signature(manifest, jws, &oidc_pin).is_err());
            let same_kid_wrong_key = Jwk {
                kid: audit_pin.kid.clone(),
                ..oidc_pin
            };
            assert!(verify_audit_manifest_signature(manifest, jws, &same_kid_wrong_key).is_err());
            let mut mutated = manifest.clone();
            mutated.push(b'\n');
            assert!(verify_audit_manifest_signature(&mutated, jws, &audit_pin).is_err());
        }

        repo.set_audit_retention_config(&AuditRetentionConfig {
            realm_id: Some("bank".into()),
            retention_days: 0,
            legal_hold: false,
            updated_by: "admin".into(),
            reason: "test".into(),
            updated_at: 2,
        })
        .await
        .unwrap();
        let config = AuditRetentionExecutionConfig {
            realm_id: Some("bank".into()),
            now_epoch: 3,
            actor: "worker".into(),
            reason: "test".into(),
            archive_required: true,
            include_metadata_in_archive: true,
            record_audit_event: true,
            timestamp: None,
        };
        let failing_archive = InMemoryWormArchive {
            reject_signature: true,
            ..Default::default()
        };
        let err = run_audit_retention_execution_job(
            &repo,
            &failing_archive,
            config.clone(),
            Some(&signer),
        )
        .await
        .unwrap_err();
        assert!(err.message().contains("signature sidecar write failed"));
        assert!(
            failing_archive
                .objects
                .borrow()
                .keys()
                .all(|key| key.ends_with(".jsonl"))
        );
        assert_eq!(
            repo.list_audit_events(Some(&"bank".into()), 10)
                .await
                .unwrap()
                .len(),
            2
        );

        let report = run_audit_retention_execution_job(&repo, &archive, config, Some(&signer))
            .await
            .unwrap();
        assert_eq!(report.status, AuditRetentionExecutionStatus::Ready);
        let sidecar = report.archive_report.unwrap().signature_object.unwrap();
        let latest = repo
            .list_audit_events(Some(&"bank".into()), 10)
            .await
            .unwrap();
        let ready = latest
            .iter()
            .find(|event| event.action == "audit_retention.ready")
            .unwrap();
        assert_eq!(
            ready.metadata_json["archive_signature_location"],
            sidecar.location
        );
    })
    .await;
}

#[test]
fn audit_signature_verification_rejects_malformed_jws() {
    let (key, pin) = test_key("audit", 1);
    let manifest = b"{\"evidence\":true}";
    let payload = URL_SAFE_NO_PAD.encode(manifest);
    let signed = |header: &str| {
        let protected = URL_SAFE_NO_PAD.encode(header);
        let signature: Signature = key.sign(format!("{protected}.{payload}").as_bytes());
        format!(
            "{protected}..{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    };
    for header in [
        r#"{"alg":"none","kid":"audit"}"#,
        r#"{"alg":"ES256"}"#,
        r#"{"alg":"ES256","kid":"audit","kid":"audit"}"#,
        r#"{"alg":"ES256","alg":"ES256","kid":"audit"}"#,
        r#"{"alg":"ES256","kid":"audit","b64":false,"crit":["b64"]}"#,
        r#"{"alg":"ES256","kid":"audit","jku":"https://example.com/jwks"}"#,
    ] {
        assert!(
            verify_audit_manifest_signature(manifest, &signed(header), &pin).is_err(),
            "{header}"
        );
    }
    let jws = signed(r#"{"kid":"audit", "alg":"ES256"}"#);
    verify_audit_manifest_signature(manifest, &jws, &pin).unwrap();
    let (protected, signature) = jws.split_once("..").unwrap();
    for invalid in [
        format!("{protected}.{payload}.{signature}"),
        format!("{protected}..{signature}."),
        format!("{protected}..{signature}="),
        format!("{protected}..AA"),
        format!("{protected}..{}", URL_SAFE_NO_PAD.encode([0; 64])),
    ] {
        assert!(
            verify_audit_manifest_signature(manifest, &invalid, &pin).is_err(),
            "{invalid}"
        );
    }
}
