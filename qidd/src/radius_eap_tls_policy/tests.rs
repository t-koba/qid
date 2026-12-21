use super::*;
use qid_core::{config::EapTlsUserMappingConfig, models::User};
use qid_storage::AnyRepository;
use sha2::{Digest, Sha256};

#[tokio::test]
async fn eap_tls_policy_resolves_only_the_exact_leaf_to_a_current_in_realm_id() {
    let dir = tempfile::tempdir().expect("test store directory");
    let path = dir.path().join("store.json");
    let repo = AnyRepository::connect(path.to_str().expect("store path"))
        .await
        .expect("test repository");
    let mut user = User {
        id: "local-user".into(),
        realm_id: "corp".into(),
        email: Some("user@example.com".into()),
        email_verified: true,
        display_name: Some("Example User".into()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.expect("local user");
    user.id = "foreign-user".into();
    user.realm_id = "other".into();
    repo.create_user(&user).await.expect("foreign user");

    let cert = rcgen::generate_simple_self_signed(vec!["user.example.com".into()])
        .expect("leaf certificate");
    let renewed = rcgen::generate_simple_self_signed(vec!["user.example.com".into()])
        .expect("different certificate with the same name");
    let leaf = cert.cert.der();
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let empty = RadiusEapTlsPolicy::new(realm).expect("empty policy");
    let leaf_chain = std::slice::from_ref(leaf);
    assert_eq!(
        empty
            .resolve_chain(&repo, leaf_chain)
            .await
            .expect("empty mapping"),
        None
    );

    realm.protocols.network_aaa.eap_tls_user_mappings = vec![EapTlsUserMappingConfig {
        sha256_fingerprint: hex::encode_upper(Sha256::digest(leaf)),
        user_id: "local-user".into(),
    }];
    let policy = RadiusEapTlsPolicy::new(realm).expect("policy");
    assert_eq!(
        policy
            .resolve_chain(&repo, leaf_chain)
            .await
            .expect("leaf lookup")
            .as_deref(),
        Some("local-user")
    );
    let non_leaf_match = [renewed.cert.der().clone(), leaf.clone()];
    let empty_leaf = [CertificateDer::from(&[][..]), leaf.clone()];
    for chain in [&[][..], &empty_leaf, &non_leaf_match[..1], &non_leaf_match] {
        assert!(
            policy
                .resolve_chain(&repo, chain)
                .await
                .expect("certificate miss")
                .is_none()
        );
    }

    for not_a_local_id in [
        "foreign-user",
        "absent-user",
        "user@example.com",
        "Example User",
    ] {
        realm.protocols.network_aaa.eap_tls_user_mappings[0].user_id = not_a_local_id.into();
        let different_mapping = RadiusEapTlsPolicy::new(realm).expect("policy");
        assert!(
            different_mapping
                .resolve_chain(&repo, leaf_chain)
                .await
                .expect("denied user lookup")
                .is_none(),
            "unexpected match for {not_a_local_id}"
        );
    }

    // Authorization uses current repository state, not a startup snapshot.
    repo.delete_user("local-user", Some(&realm.id))
        .await
        .expect("delete local user");
    assert!(
        policy
            .resolve_chain(&repo, leaf_chain)
            .await
            .expect("deleted user")
            .is_none()
    );
}
