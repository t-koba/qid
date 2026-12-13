//! Shared repository-level attestation lifecycle contract.
//!
//! File, SQLite and PostgreSQL backends run this exact scenario so every
//! store answers attestation, expiry, audit and cascade questions the same
//! way. Backend-specific setup stays with the callers (temporary directories
//! and `AnyRepository` wiring for file/SQLite, owned-database allocation for
//! PostgreSQL), as does backend-only fault injection such as SQLite triggers
//! or file stage blocks.

use qid_core::{
    identity_assurance::Attestation,
    models::{AuditEvent, CiamProgressiveProfile, User},
    tenant::{RealmId, TenantId},
};
use qid_storage::prelude::*;
use std::collections::BTreeMap;

/// Realm, user and audit names for one run of the attestation lifecycle.
///
/// File/SQLite runs use fixed names (`r`, `peer`, `u`, ...); the PostgreSQL
/// run derives unique names per owned database. `audit_prefix` namespaces
/// the audit ids minted by the contract; file/SQLite keep it empty so their
/// bare ids are unchanged.
pub struct AttestationCtx {
    /// Tenant that owns both the attested realm and its peer.
    pub tenant: String,
    /// Realm the attested user lives in.
    pub realm: String,
    /// Second realm used for the cross-realm rejection checks.
    pub peer: String,
    /// Attested user id.
    pub user: String,
    /// First extra user, seeded only to exercise expiry cleanup.
    pub user_v: String,
    /// Second extra user, seeded only to exercise expiry cleanup.
    pub user_w: String,
    /// Prefix for every audit id minted by the contract (may be empty).
    pub audit_prefix: String,
}

impl AttestationCtx {
    fn aid(&self, name: &str) -> String {
        format!("{}{}", self.audit_prefix, name)
    }

    fn proof(&self) -> Attestation {
        Attestation {
            realm_id: self.realm.clone(),
            user_id: self.user.clone(),
            trust_framework: "test".into(),
            verified_at_epoch_seconds: 10,
            expires_at_epoch_seconds: 20,
            claims: [("name".into(), "Verified".into())].into(),
        }
    }

    fn account(&self, id: &str) -> User {
        User {
            id: id.into(),
            realm_id: self.realm.clone(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        }
    }

    fn audit(&self, name: &str, op: &str) -> AuditEvent {
        AuditEvent {
            id: self.aid(name),
            realm_id: Some(self.realm.clone()),
            actor: "admin".into(),
            action: format!("ciam.attestation.{op}"),
            target_type: "user".into(),
            target_id: self.user.clone(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: 10,
            previous_hash: None,
            event_hash: None,
        }
    }
}

/// Run the attestation lifecycle: seed, the invalid-claims matrix, peer
/// no-op revocation, the expiry window, the invalid-audit matrix,
/// replacement, expiry cleanup, revocation, the audit chain and the
/// delete-user cascade.
pub async fn assert_attestation_lifecycle<R>(repo: &R, ctx: &AttestationCtx)
where
    R: RealmRepository + UserRepository + CiamRepository + AuditRepository,
{
    let tenant = TenantId::from(ctx.tenant.as_str());
    let realm_id = RealmId::from(ctx.realm.clone());
    let peer_id = RealmId::from(ctx.peer.clone());

    for name in [&ctx.realm, &ctx.peer] {
        repo.create_realm(
            &tenant,
            &RealmId::from(name.as_str()),
            &format!("https://{name}.example.org"),
            None,
        )
        .await
        .expect("create attestation realm failed");
    }
    repo.create_user(&ctx.account(&ctx.user))
        .await
        .expect("create attestation user failed");
    let seed = ctx.proof();
    repo.put_ciam_attestation(&seed, 10, &ctx.audit("seed", "put"))
        .await
        .expect("seed attestation failed");

    // Invalid snapshots are rejected.
    for change in [
        serde_json::json!({"realm_id": ctx.peer}),
        serde_json::json!({"user_id":"missing"}),
        serde_json::json!({"realm_id":""}),
        serde_json::json!({"user_id":" "}),
        serde_json::json!({"trust_framework":" "}),
        serde_json::json!({"claims":{"time":"x"}}),
        serde_json::json!({"claims":{"":"x"}}),
        serde_json::json!({"verified_at_epoch_seconds":0}),
        serde_json::json!({"verified_at_epoch_seconds":16}),
        serde_json::json!({"expires_at_epoch_seconds":15}),
        serde_json::json!({"expires_at_epoch_seconds":253402300800u64}),
        serde_json::json!({"expires_at_epoch_seconds":u64::MAX}),
    ] {
        let mut value = serde_json::to_value(ctx.proof()).expect("snapshot must serialize");
        value
            .as_object_mut()
            .expect("snapshot must be an object")
            .extend(change.as_object().unwrap().clone());
        let snapshot: Attestation =
            serde_json::from_value(value).expect("changed snapshot must deserialize");
        let event = AuditEvent {
            realm_id: Some(snapshot.realm_id.clone()),
            target_id: snapshot.user_id.clone(),
            ..ctx.audit("invalid", "put")
        };
        assert!(
            repo.put_ciam_attestation(&snapshot, 15, &event)
                .await
                .is_err(),
            "{change}"
        );
    }

    // A progressive profile coexists with the attestation untouched.
    repo.store_ciam_progressive_profile(&CiamProgressiveProfile {
        id: ctx.aid("profile"),
        realm_id: ctx.realm.clone(),
        user_id: ctx.user.clone(),
        profile_json: serde_json::json!({"name":"Edited"}),
        passwordless_migrated_at: None,
        created_at: 11,
        updated_at: 11,
    })
    .await
    .expect("store progressive profile failed");

    // Revoking the peer realm is a no-op for this realm's attestation.
    repo.revoke_ciam_attestation(
        &peer_id,
        &ctx.user,
        &AuditEvent {
            realm_id: Some(ctx.peer.clone()),
            ..ctx.audit("peer", "revoke")
        },
    )
    .await
    .expect("revoking the peer realm must succeed");
    assert!(
        repo.current_ciam_attestation(&peer_id, &ctx.user, 10)
            .await
            .expect("read peer attestation failed")
            .is_none()
    );

    // Active only within [verified_at, expires_at).
    for now in [9, 20] {
        assert!(
            repo.current_ciam_attestation(&realm_id, &ctx.user, now)
                .await
                .expect("read attestation window failed")
                .is_none()
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &ctx.user, 10)
            .await
            .expect("read seeded attestation failed"),
        Some(seed.clone())
    );

    // Invalid audits are rejected and leave the stored attestation untouched.
    let replacement = Attestation {
        claims: BTreeMap::new(),
        expires_at_epoch_seconds: 30,
        ..ctx.proof()
    };
    let put = ctx.audit("replace", "put");
    let revoke = ctx.audit("remove", "revoke");
    for bad in [
        AuditEvent {
            actor: " ".into(),
            ..put.clone()
        },
        AuditEvent {
            realm_id: None,
            ..put.clone()
        },
        AuditEvent {
            target_type: "client".into(),
            ..put.clone()
        },
        AuditEvent {
            target_id: ctx.user_v.clone(),
            ..put.clone()
        },
        revoke.clone(),
        ctx.audit("seed", "put"),
    ] {
        assert!(
            repo.put_ciam_attestation(&replacement, 11, &bad)
                .await
                .is_err()
        );
    }
    for bad in [&put, &ctx.audit("seed", "revoke")] {
        assert!(
            repo.revoke_ciam_attestation(&realm_id, &ctx.user, bad)
                .await
                .is_err()
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &ctx.user, 11)
            .await
            .expect("read attestation after rejected audits failed"),
        Some(seed.clone()),
        "a failing audit must leave no attestation behind"
    );

    // Replacement commits atomically with its audit.
    repo.put_ciam_attestation(&replacement, 11, &put)
        .await
        .expect("replace attestation failed");

    // Expiry cleanup removes expired records while the unexpired survives.
    for (user_id, tag) in [(&ctx.user_v, "v"), (&ctx.user_w, "w")] {
        repo.create_user(&ctx.account(user_id))
            .await
            .expect("create cleanup user failed");
        repo.put_ciam_attestation(
            &Attestation {
                user_id: user_id.clone(),
                ..ctx.proof()
            },
            10,
            &AuditEvent {
                target_id: user_id.clone(),
                ..ctx.audit(tag, "put")
            },
        )
        .await
        .expect("seed cleanup attestation failed");
    }
    assert!(repo.cleanup_expired_ciam_attestations(20, 0).await.is_err());
    for expected in [1, 1, 0] {
        assert_eq!(
            repo.cleanup_expired_ciam_attestations(20, 1)
                .await
                .expect("cleanup expired attestations failed"),
            expected
        );
    }
    // Read back at 10, when the seeded v/w attestations were valid: at 20
    // an expired-but-stored row would also read as None, proving nothing
    // about deletion. None at 10 proves the rows were actually removed.
    for user_id in [&ctx.user_v, &ctx.user_w] {
        assert!(
            repo.current_ciam_attestation(&realm_id, user_id, 10)
                .await
                .expect("read cleaned attestation failed")
                .is_none(),
            "expired attestation {user_id} must be gone after cleanup"
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &ctx.user, 20)
            .await
            .expect("read replacement attestation failed"),
        Some(replacement.clone())
    );

    // Revoke and read back the revoked (inactive) semantics.
    repo.revoke_ciam_attestation(&realm_id, &ctx.user, &revoke)
        .await
        .expect("revoke attestation failed");
    assert!(
        repo.current_ciam_attestation(&realm_id, &ctx.user, 11)
            .await
            .expect("read revoked attestation failed")
            .is_none()
    );

    // The replacement and revocation audits are chained into history.
    let events = repo
        .list_audit_events(Some(&realm_id), 10)
        .await
        .expect("list attestation audits failed");
    assert_eq!(events.len(), 5);
    for expected in [&put, &revoke] {
        let event = events.iter().find(|e| e.id == expected.id).unwrap();
        assert_eq!(event.action, expected.action);
        assert!(event.event_hash.is_some());
    }

    // Deleting the user cascades its attestation; a recreated user starts clean.
    repo.put_ciam_attestation(&seed, 11, &ctx.audit("restore", "put"))
        .await
        .expect("restore attestation failed");
    repo.delete_user(&ctx.user, Some(ctx.realm.as_str()))
        .await
        .expect("delete attestation user failed");
    repo.create_user(&ctx.account(&ctx.user))
        .await
        .expect("recreate attestation user failed");
    assert!(
        repo.current_ciam_attestation(&realm_id, &ctx.user, 11)
            .await
            .expect("read cascaded attestation failed")
            .is_none()
    );
}
