use super::*;

/// Validate loaded records and rebuild derived indexes without persisting.
///
/// Runtime opens reject stores that require key or DCR normalization.
pub(in crate::file) fn index_loaded_store(store: &mut Store) -> QidResult<bool> {
    store.dcr_rebuild_index();
    store.index_selectors()?;
    store.oidc_logout_delivery_due.clear();
    store.oidc_logout_delivery_expiries.clear();
    for (id, delivery) in &store.oidc_logout_deliveries {
        if id != &delivery.id
            || delivery.realm_id.is_empty()
            || delivery.session_id.is_empty()
            || delivery.client_registration_id.is_empty()
            || delivery.client_id.is_empty()
            || delivery.callback_uri.is_empty()
            || delivery.issuer.is_empty()
            || delivery.jti.is_empty()
            || delivery.issued_at >= delivery.expires_at
            || delivery.available_at > i64::MAX as u64
            || delivery.expires_at > i64::MAX as u64
            || delivery
                .lease_until
                .is_some_and(|until| until > i64::MAX as u64)
            || delivery.lease_until.is_some() != delivery.lease_token.is_some()
            || delivery
                .lease_until
                .is_some_and(|until| delivery.available_at != until)
        {
            return Err(QidError::Internal {
                message: "invalid stored OIDC logout delivery".into(),
            });
        }
        store
            .oidc_logout_delivery_due
            .insert((delivery.available_at, id.clone()));
        store
            .oidc_logout_delivery_expiries
            .insert((delivery.expires_at, id.clone()));
    }
    // A missing realm remains inaccessible until create_realm purges its
    // orphaned users. Missing users, in contrast, could allow ID reuse.
    for (user, a) in &store.ciam_attestations {
        if user != &a.user_id
            || !store.attestation_user_matches(a)
            || a.validate_current(a.verified_at_epoch_seconds).is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored attestation or owner".into(),
            });
        }
        store
            .attestation_expiries
            .insert((a.expires_at_epoch_seconds, user.clone()));
    }
    // Owner/key mismatches and rows failing current `validate()` are
    // structural corruption and fail closed; puts always validate, so an
    // invalid stored enrollment can only come from an older writer.
    for (key, enrollment) in &store.aauth_agent_enrollments {
        if key
            != &aauth::enrollment_key(
                &enrollment.realm_id,
                &enrollment.person_server_issuer,
                &enrollment.agent_id,
            )
            || !store.aauth_enrollment_user_matches(enrollment)
            || enrollment.validate().is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth enrollment or owner".into(),
            });
        }
        store
            .aauth_enrollment_expiries
            .insert((enrollment.expires_at_epoch_seconds, key.clone()));
    }
    store.rebuild_identity_indexes();
    store.rebuild_aauth_thumbprint_index();
    for (key, interaction) in &store.aauth_person_token_interactions {
        if key
            != &aauth::person_token_interaction_key(
                &interaction.realm_id,
                &interaction.person_server_issuer,
                &interaction.id,
            )
            || !store.aauth_person_token_interaction_matches(interaction)
            || interaction.validate().is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth person token interaction or owner".into(),
            });
        }
    }
    for (key, grant) in &store.aauth_person_token_grants {
        if key
            != &aauth::person_token_grant_key(
                &grant.realm_id,
                &grant.person_server_issuer,
                &grant.agent_id,
                &grant.agent_key_thumbprint,
                &grant.user_id,
                &grant.resource,
            )
            || !store
                .users
                .get(&grant.user_id)
                .is_some_and(|user| user.id == grant.user_id && user.realm_id == grant.realm_id)
            || grant.validate().is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth person token grant or owner".into(),
            });
        }
    }
    store.rebuild_aauth_person_token_code_index();
    for (id, row) in &store.admin_elevations {
        if row.id != *id {
            return Err(QidError::Internal {
                message: "admin elevation index is inconsistent".into(),
            });
        }
        store
            .admin_elevation_expiries
            .insert((row.elevation_expires_at, id.clone()));
    }
    // Duplicate profile IDs across distinct owners are corruption: SQL
    // primary keys cannot represent that state, and puts already refuse
    // new foreign bindings.
    {
        let mut profile_owners: std::collections::HashMap<&str, (&str, &str)> =
            std::collections::HashMap::new();
        for profile in store.ciam_profiles.values() {
            match profile_owners.get(profile.id.as_str()) {
                Some(owner) if *owner != (profile.realm_id.as_str(), profile.user_id.as_str()) => {
                    return Err(QidError::Internal {
                        message: "duplicate CIAM progressive profile id".into(),
                    });
                }
                Some(_) => {}
                None => {
                    profile_owners
                        .insert(profile.id.as_str(), (&profile.realm_id, &profile.user_id));
                }
            }
        }
    }
    let mut rekeyed = rekey_records(
        &mut store.ciam_profiles,
        |p| scoped_record_key(&p.realm_id, &p.user_id),
        "CIAM progressive profile owners",
    )?;
    rekeyed |= rekey_records(
        &mut store.audit_retention_configs,
        |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
        "audit retention streams",
    )?;
    rekeyed |= rekey_records(
        &mut store.iga_entitlements,
        |e| scoped_record_key(&e.tenant_id, &e.id),
        "IGA entitlement owners",
    )?;
    rekeyed |= rekey_records(
        &mut store.iga_access_packages,
        |p| scoped_record_key(&p.tenant_id, &p.id),
        "IGA access package owners",
    )?;
    Ok(rekeyed)
}
