use super::*;

/// Validate loaded records and rebuild derived indexes without persisting.
///
/// Runtime opens reject stores that require key or DCR normalization.
pub(in crate::file) fn index_loaded_store(store: &mut Store) -> QidResult<()> {
    store.dcr_rebuild_index();
    store.index_selectors()?;
    validate_authenticators(store)?;
    vc::validate_slots(store)?;
    let mut relationships = std::collections::HashSet::new();
    if store
        .relationship_tuples
        .iter()
        .any(|t| !relationships.insert(rebac::tuple_key(t)))
    {
        return Err(QidError::Config {
            message: "duplicate relationship tuple".into(),
        });
    }
    for (uri, req) in &store.par_requests {
        if uri != &req.request_uri || crate::domain::validate_par(req).is_err() {
            return Err(QidError::Config {
                message: "invalid stored PAR binding or time".into(),
            });
        }
    }
    let mut codes = std::collections::HashSet::new();
    for (id, g) in &store.device_authorization_grants {
        if !codes.insert(&g.user_code)
            || id != &g.device_code_hash
            || crate::domain::GrantState::from(g).validate().is_err()
        {
            return Err(QidError::Config {
                message: "invalid stored device grant binding or time".into(),
            });
        }
    }
    for (id, g) in &store.backchannel_authentication_grants {
        if id != &g.auth_req_id_hash || crate::domain::GrantState::from(g).validate().is_err() {
            return Err(QidError::Config {
                message: "invalid stored backchannel grant binding or time".into(),
            });
        }
    }
    for (id, session) in &store.sessions {
        if id != &session.id || crate::domain::validate_session_times(session).is_err() {
            return Err(QidError::Config {
                message: "invalid stored session binding or timestamps".into(),
            });
        }
    }
    for (jti, token) in &store.access_tokens {
        if jti != &token.jti || crate::domain::validate_access_token_times(token).is_err() {
            return Err(QidError::Config {
                message: "invalid stored access token binding or timestamps".into(),
            });
        }
    }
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
    store.rebuild_identity_indexes()?;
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
    let mut identities = HashSet::new();
    for (id, admin) in &store.admins {
        validate_key(id, &admin.id)?;
        if !identities.insert((&admin.tenant_id, &admin.subject)) {
            return Err(QidError::Config {
                message: "duplicate admin identity".into(),
            });
        }
    }
    for (id, approval) in &store.admin_approvals {
        validate_key(id, &approval.id)?;
    }
    for (id, row) in &store.admin_elevations {
        validate_key(id, &row.id)?;
        store
            .admin_elevation_expiries
            .insert((row.elevation_expires_at, id.clone()));
    }
    // Strict JSON parsing guarantees unique keys. Requiring the canonical
    // key for every record therefore also guarantees unique owner bindings.
    for (key, token) in &store.password_reset_tokens {
        token.validate()?;
        validate_key(key, &token.id)?;
    }
    for (key, grant) in &store.ciam_consent_grants {
        grant.validate()?;
        validate_key(key, &grant.id)?;
    }
    for (key, grant) in &store.iga_access_grants {
        grant.validate()?;
        validate_key(key, &grant.id)?;
    }
    for (key, grant) in &store.iga_jit_privilege_grants {
        grant.validate()?;
        validate_key(key, &grant.id)?;
    }
    let mut profile_ids = HashSet::new();
    for (key, profile) in &store.ciam_profiles {
        validate_key(key, scoped_record_key(&profile.realm_id, &profile.user_id))?;
        if !profile_ids.insert(&profile.id) {
            return Err(QidError::Internal {
                message: "duplicate CIAM progressive profile id".into(),
            });
        }
    }
    for (key, config) in &store.audit_retention_configs {
        validate_key(
            key,
            crate::domain::audit_retention_stream_id(config.realm_id.as_deref()),
        )?;
    }
    for (key, entitlement) in &store.iga_entitlements {
        validate_key(
            key,
            scoped_record_key(&entitlement.tenant_id, &entitlement.id),
        )?;
    }
    for (key, package) in &store.iga_access_packages {
        validate_key(key, scoped_record_key(&package.tenant_id, &package.id))?;
    }
    Ok(())
}

fn validate_key(actual: &str, expected: impl AsRef<str>) -> QidResult<()> {
    if actual != expected.as_ref() {
        return Err(QidError::Config {
            message:
                "file store contains unnormalized keys; only the current store format is supported"
                    .into(),
        });
    }
    Ok(())
}

// Enrollment preserves these invariants. Login need not scan unrelated users' keys.
fn validate_authenticators(store: &Store) -> QidResult<()> {
    let mut ids = HashSet::new();
    let mut raw = HashSet::new();
    for (user, rows) in &store.webauthn_credentials {
        for cred in rows {
            if user != &cred.user_id || !ids.insert(&cred.id) || !raw.insert(&cred.credential_id) {
                return Err(QidError::Config {
                    message: "invalid or duplicate WebAuthn credential binding".into(),
                });
            }
        }
    }
    let mut users = HashSet::new();
    for (id, cred) in &store.totp_credentials {
        if id != &cred.id || !users.insert(&cred.user_id) {
            return Err(QidError::Config {
                message: "invalid or duplicate TOTP credential binding".into(),
            });
        }
    }
    Ok(())
}
