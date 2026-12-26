use super::*;

fn grant(permissions: &[&str]) -> CiamConsentGrant {
    CiamConsentGrant {
        id: permissions.join(","),
        realm_id: "r".into(),
        user_id: "u".into(),
        client_id: "c".into(),
        client_registration_id: Some("reg-c".into()),
        granted_claims: permissions.iter().map(|s| s.to_string()).collect(),
        terms_version: None,
        granted_at_epoch_seconds: 1,
        revoked: false,
    }
}

fn release(grants: &[CiamConsentGrant]) -> Release<'_> {
    Release {
        realm_id: "r",
        user_id: "u",
        client_id: "c",
        client_registration_id: "reg-c",
        allowed_frameworks: &["tf"],
        allowed_claims: &["given_name", "family_name", "time"],
        grants,
        now_epoch_seconds: 110,
    }
}

fn snapshot(claims: &BTreeMap<String, String>) -> Attestation {
    Attestation {
        realm_id: "r".into(),
        user_id: "u".into(),
        trust_framework: "tf".into(),
        verified_at_epoch_seconds: 100,
        expires_at_epoch_seconds: 120,
        claims: claims.clone(),
    }
}

#[test]
fn independent_field_release_and_proofing_only() {
    let claims = ["given_name", "family_name", "time", "other"]
        .map(|s| (s.to_string(), s.to_uppercase()))
        .into();
    let snapshot = snapshot(&claims);
    let grants = [
        grant(&["verified_claims"]),
        grant(&[
            "verified_claims.time",
            "verified_claims.given_name",
            "verified_claims.family_name",
            "verified_claims.other",
        ]),
    ];
    let mut request = json!({"verification":{"trust_framework":{"values":["other","tf"]},"time":{"max_age":10}},
            "claims":{"given_name":{"values":["GIVEN_NAME"]},"family_name":{"value":"wrong"},"other":null,"time":null}});
    assert_eq!(
        project(&request, &snapshot, &release(&grants)),
        Some(
            json!({"verification":{"trust_framework":"tf","time":"1970-01-01T00:01:40Z"},"claims":{"given_name":"GIVEN_NAME"}})
        )
    );
    assert!(project(&request, &snapshot, &release(&grants[..1])).is_none());
    request["verification"]["time"] = json!({"max_age":9});
    assert!(project(&request, &snapshot, &release(&grants)).is_none());
    assert!(project(&request, &snapshot, &release(&grants[..1])).is_none());
    request["verification"]["time"] = Value::Null;
    let proof = json!({"verification":{"trust_framework":"tf"},"claims":{}});
    assert_eq!(
        project(&request, &snapshot, &release(&grants[..1])),
        Some(proof.clone())
    );
    assert_eq!(
        project(
            &json!({"verification":{},"claims":{}}),
            &snapshot,
            &release(&grants)
        ),
        Some(proof)
    );
    assert_eq!(
        project(
            &json!({"verification":{"trust_framework":null},"claims":{"family_name":null}}),
            &snapshot,
            &release(&grants)
        ),
        Some(
            json!({"verification":{"trust_framework":"tf"},"claims":{"family_name":"FAMILY_NAME"}})
        )
    );
    assert!(project(&request, &snapshot, &release(&grants[1..])).is_none());
}

#[test]
fn verification_failures_suppress_even_with_framework_consent() {
    let claims = BTreeMap::new();
    let snapshot = snapshot(&claims);
    let grants = [grant(&["verified_claims", "verified_claims.time"])];
    let release = release(&grants);
    for request in [
        json!({"verification":{}}),
        json!({"verification":{},"claims":null}),
        json!({"verification":{"evidence":null},"claims":{}}),
        json!({"verification":{"time":{"max_age":-1}},"claims":{}}),
        json!({"verification":{"trust_framework":{"value":"TF"}},"claims":{}}),
        json!({"verification":{"trust_framework":{"values":["tf",null]}},"claims":{}}),
    ] {
        assert!(
            project(&request, &snapshot, &release).is_none(),
            "{request}"
        );
    }
}

#[test]
fn account_validity_policy_and_active_grants_are_mandatory() {
    let claims = BTreeMap::new();
    let snapshot = snapshot(&claims);
    let request = json!({"verification":{},"claims":{}});
    let base = grant(&["verified_claims"]);
    let valid = release(std::slice::from_ref(&base));
    for invalid in [
        Release {
            now_epoch_seconds: 99,
            ..valid
        },
        Release {
            now_epoch_seconds: 120,
            ..valid
        },
        Release {
            allowed_frameworks: &[],
            ..valid
        },
    ] {
        assert!(project(&request, &snapshot, &invalid).is_none());
    }
    for wrong in [
        Attestation {
            realm_id: "other".into(),
            ..snapshot.clone()
        },
        Attestation {
            user_id: "other".into(),
            ..snapshot.clone()
        },
    ] {
        assert!(project(&request, &wrong, &valid).is_none());
    }
    let invalid = [
        CiamConsentGrant {
            client_registration_id: Some("prior".into()),
            ..base.clone()
        },
        CiamConsentGrant {
            revoked: true,
            ..base.clone()
        },
        CiamConsentGrant {
            granted_at_epoch_seconds: 111,
            ..base.clone()
        },
        CiamConsentGrant {
            realm_id: "other".into(),
            ..base.clone()
        },
        CiamConsentGrant {
            user_id: "other".into(),
            ..base.clone()
        },
        CiamConsentGrant {
            client_id: "other".into(),
            ..base
        },
    ];
    assert!(project(&request, &snapshot, &release(&invalid)).is_none());
}
