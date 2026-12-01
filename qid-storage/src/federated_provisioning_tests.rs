use crate::Repository;
use qid_core::{
    QidResult,
    models::{AuditEvent, CiamIdentityLink, User},
    tenant::{RealmId, TenantId},
};

pub(crate) struct Provisioning {
    pub user: User,
    pub link: CiamIdentityLink,
    account_audit: AuditEvent,
    link_audit: AuditEvent,
    realm: RealmId,
}

impl Provisioning {
    pub async fn setup(repo: &impl Repository) -> Self {
        let realm = RealmId::from("federation");
        repo.create_realm(
            &TenantId::from("tenant"),
            &realm,
            "https://qid.example",
            None,
        )
        .await
        .unwrap();
        let user = User {
            id: "new-user".into(),
            realm_id: realm.as_str().to_owned(),
            email: Some("alice@example.com".into()),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        };
        let link = CiamIdentityLink {
            id: "first-link".into(),
            realm_id: realm.as_str().to_owned(),
            user_id: user.id.clone(),
            provider: "provider".into(),
            external_subject: "external-alice".into(),
            external_email: user.email.clone(),
            profile_json: serde_json::json!({}),
            linked_at_epoch_seconds: 100,
            verified: true,
        };
        let audit = |id: &str, action: &str| AuditEvent {
            id: id.into(),
            realm_id: Some(realm.as_str().to_owned()),
            actor: "federation-broker".into(),
            action: action.into(),
            target_type: "ciam_identity".into(),
            target_id: user.id.clone(),
            reason: "test".into(),
            metadata_json: serde_json::json!({}),
            created_at: 100,
            previous_hash: None,
            event_hash: None,
        };
        repo.append_audit_event(&audit("prior-audit", "prior-action"))
            .await
            .unwrap();
        let account_audit = audit("jit-created", "federation.jit_account_created");
        let link_audit = audit("ciam-stored", "federation.ciam_identity_link_stored");
        Self {
            user,
            link,
            account_audit,
            link_audit,
            realm,
        }
    }

    pub async fn run(&self, repo: &impl Repository) -> QidResult<()> {
        repo.provision_federated_identity(
            &self.user,
            &self.link,
            &self.account_audit,
            &self.link_audit,
        )
        .await
    }

    pub async fn assert_state(&self, repo: &impl Repository, provisioned: bool) {
        let users = repo.list_users(&self.realm).await.unwrap();
        let links = repo
            .list_ciam_identity_links(&self.realm, &self.user.id)
            .await
            .unwrap();
        let resolved = repo
            .get_ciam_identity_link_by_external_subject(
                &self.realm,
                &self.link.provider,
                &self.link.external_subject,
            )
            .await
            .unwrap();
        let audits = repo.list_audit_events(Some(&self.realm), 10).await.unwrap();
        let chain = repo.verify_audit_chain(Some(&self.realm)).await.unwrap();
        assert!(chain.valid, "{chain:?}");
        assert_eq!(chain.first_event_id.as_deref(), Some("prior-audit"));
        if provisioned {
            assert_eq!(users.len(), 1);
            assert_eq!(users[0].id, self.user.id);
            assert_eq!(links.as_slice(), std::slice::from_ref(&self.link));
            assert_eq!(resolved.as_ref(), Some(&self.link));
            assert_eq!(audits.len(), 3);
            let account_audit = audits
                .iter()
                .find(|event| event.id == self.account_audit.id)
                .unwrap();
            let link_audit = audits
                .iter()
                .find(|event| event.id == self.link_audit.id)
                .unwrap();
            assert_eq!(link_audit.previous_hash, account_audit.event_hash);
            assert_eq!(
                chain.last_event_id.as_deref(),
                Some(self.link_audit.id.as_str())
            );
        } else {
            assert!(users.is_empty());
            assert!(links.is_empty());
            assert!(resolved.is_none());
            assert_eq!(audits.len(), 1);
            assert_eq!(audits[0].id, "prior-audit");
        }
    }
}
