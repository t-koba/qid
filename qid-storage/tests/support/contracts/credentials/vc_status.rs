use super::*;

/// VC status records are globally create-once by credential ID, independent of realm payload.
pub async fn assert_vc_credential_status_identity_collision<R>(repo: &R)
where
    R: VcRepository,
{
    let incumbent = VcCredentialStatusRecord {
        credential_id: "credential-vc-owner".to_string(),
        realm_id: "realm-vc-owner".to_string(),
        subject: "user-vc-owner".to_string(),
        issuer: "https://issuer.example.com/owner".to_string(),
        status_list_uri: "https://issuer.example.com/status/owner".to_string(),
        issued_at: 1_000,
        expires_at: 2_000,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    };
    repo.store_vc_credential_status(&incumbent)
        .await
        .expect("store incumbent VC credential status failed");
    // The store assigns the first per-issuer index; later assertions compare
    // against the persisted assignment, not the unassigned input.
    let incumbent = VcCredentialStatusRecord {
        status_list_index: Some(0),
        ..incumbent
    };

    let collision = VcCredentialStatusRecord {
        realm_id: "realm-vc-other".to_string(),
        subject: "user-vc-other".to_string(),
        issuer: "https://issuer.example.com/other".to_string(),
        status_list_uri: "https://issuer.example.com/status/other".to_string(),
        issued_at: 3_000,
        expires_at: 4_000,
        revoked: true,
        revocation_reason: Some("foreign payload".to_string()),
        revoked_at: Some(3_500),
        status_list_index: None,
        ..incumbent.clone()
    };
    assert!(
        repo.store_vc_credential_status(&collision).await.is_err(),
        "a different realm's VC status must not reuse an existing credential ID"
    );
    assert_eq!(
        repo.get_vc_credential_status(&incumbent.credential_id)
            .await
            .expect("get incumbent VC credential status after collision failed"),
        Some(incumbent.clone()),
        "a credential-ID collision changed the incumbent status record"
    );

    let distinct = VcCredentialStatusRecord {
        credential_id: "credential-vc-distinct".to_string(),
        status_list_uri: "https://issuer.example.com/status/distinct".to_string(),
        status_list_index: None,
        ..incumbent.clone()
    };
    let mut preassigned = distinct.clone();
    preassigned.status_list_index = incumbent.status_list_index;
    assert!(repo.store_vc_credential_status(&preassigned).await.is_err());
    let assigned = repo
        .store_vc_credential_status(&distinct)
        .await
        .expect("a distinct VC credential ID must be storable");
    assert_eq!(assigned, 1);
    let distinct = VcCredentialStatusRecord {
        status_list_index: Some(assigned),
        ..distinct
    };
    assert_eq!(
        repo.get_vc_credential_status(&distinct.credential_id)
            .await
            .expect("get distinct VC credential status failed"),
        Some(distinct),
        "distinct VC credential status did not round-trip"
    );
}
