use super::*;

#[test]
fn grant_filter_by_client() {
    let grants = vec![
        Grant {
            id: "g1".to_string(),
            client_id: "client-a".to_string(),
            subject: "user-1".to_string(),
            resource: None,
            scopes: vec!["read".to_string()],
            created_at: 1000,
            expires_at: None,
            revoked: false,
        },
        Grant {
            id: "g2".to_string(),
            client_id: "client-b".to_string(),
            subject: "user-1".to_string(),
            resource: None,
            scopes: vec!["write".to_string()],
            created_at: 1000,
            expires_at: None,
            revoked: false,
        },
    ];
    let filtered = filter_grants_by_client(&grants, "client-a");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "g1");
}

#[test]
fn grant_revocation() {
    let mut grants = vec![Grant {
        id: "g1".to_string(),
        client_id: "client-a".to_string(),
        subject: "user-1".to_string(),
        resource: None,
        scopes: vec![],
        created_at: 1000,
        expires_at: None,
        revoked: false,
    }];
    revoke_grant(&mut grants, "g1").unwrap();
    assert!(grants[0].revoked);
}
