use anyhow::{Context, bail};
use qid_core::config::{PolicyBundleConfig, QidConfig, RealmConfig, StaticClientConfig};
use qid_core::models::{Client, PolicyBundle};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::AnyRepository;
use qid_storage::prelude::*;
use sha2::{Digest, Sha256};
use std::path::Path;

pub(super) async fn seed_configured_realms_and_clients(
    repo: &AnyRepository,
    config: &QidConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    let existing_realms = repo
        .list_realms()
        .await
        .context("failed to list configured realms")?;
    let served_realm_ids: Vec<RealmId> = config
        .realms
        .iter()
        .map(|realm| RealmId::from(realm.id.clone()))
        .collect();
    verify_existing_realm_bindings(repo, config, &existing_realms).await?;
    for realm in &config.realms {
        match existing_realms
            .iter()
            .find(|(realm_id, _)| realm_id == &realm.id)
        {
            Some(_) => {}
            None => {
                repo.create_realm(
                    &TenantId::from(realm.tenant_id.as_deref().unwrap_or("default")),
                    &RealmId::from(realm.id.clone()),
                    &realm.issuer,
                    realm.display_name.as_deref(),
                )
                .await
                .with_context(|| format!("failed to create configured realm {}", realm.id))?;
            }
        }

        verify_stored_active_policy_bundle(repo, realm).await?;

        for client_config in &realm.clients {
            seed_configured_client(repo, realm, client_config, &served_realm_ids).await?;
        }

        if qid_policy::Decision::parse(&realm.policy.default_decision).is_none() {
            bail!(
                "realm {} has invalid policy default_decision: {}",
                realm.id,
                realm.policy.default_decision
            );
        }
        for bundle_config in &realm.policy.bundles {
            seed_policy_bundle(repo, config_path, realm, bundle_config).await?;
        }
    }
    Ok(())
}

async fn verify_existing_realm_bindings(
    repo: &AnyRepository,
    config: &QidConfig,
    existing_realms: &[(String, String)],
) -> anyhow::Result<()> {
    for realm in &config.realms {
        let Some((_, issuer)) = existing_realms.iter().find(|(id, _)| id == &realm.id) else {
            continue;
        };
        if issuer != &realm.issuer {
            bail!(
                "configured realm {} issuer mismatch: storage has {issuer}, config has {}",
                realm.id,
                realm.issuer
            );
        }
        let tenant = repo
            .get_realm_tenant(&RealmId::from(realm.id.clone()))
            .await?
            .with_context(|| format!("configured realm {} has no tenant binding", realm.id))?;
        if let Some(expected) = &realm.tenant_id
            && expected != &tenant
        {
            bail!(
                "configured realm {} tenant mismatch: storage has {tenant}, config has {expected}",
                realm.id
            );
        }
    }
    Ok(())
}

async fn seed_configured_client(
    repo: &AnyRepository,
    realm: &RealmConfig,
    client_config: &StaticClientConfig,
    served_realm_ids: &[RealmId],
) -> anyhow::Result<()> {
    let expected = static_client_to_model(&realm.id, client_config);
    match repo
        .get_client_by_client_id(&RealmId::from(realm.id.clone()), &expected.client_id)
        .await
        .with_context(|| {
            format!(
                "failed to read configured client {} in realm {}",
                expected.client_id, realm.id
            )
        })? {
        Some(existing) if client_matches_static_config(&existing, &expected) => {}
        Some(existing) => {
            bail!(
                "configured client {} in realm {} differs from storage record {}",
                expected.client_id,
                realm.id,
                existing.id
            );
        }
        None => {
            qid_storage::ensure_client_id_unambiguous(
                repo,
                served_realm_ids,
                &expected.client_id,
                &RealmId::from(realm.id.clone()),
            )
            .await
            .with_context(|| {
                format!(
                    "failed to create configured client {} in realm {}",
                    expected.client_id, realm.id
                )
            })?;
            repo.create_client(&expected).await.with_context(|| {
                format!(
                    "failed to create configured client {} in realm {}",
                    expected.client_id, realm.id
                )
            })?;
        }
    }
    Ok(())
}

/// Refuse startup when storage holds an active bundle that configuration no
/// longer names as the realm's single enforcing bundle. Zero active bundles
/// pass through to the configured seeding (which still detects mode drift on a
/// matching stored record); startup never silently keeps or deletes an active
/// record that configuration dropped.
async fn verify_stored_active_policy_bundle(
    repo: &AnyRepository,
    realm: &RealmConfig,
) -> anyhow::Result<()> {
    let active: Vec<_> = repo
        .list_policy_bundles(&RealmId::from(realm.id.clone()))
        .await
        .with_context(|| format!("failed to list policy bundles in realm {}", realm.id))?
        .into_iter()
        .filter(|bundle| bundle.active)
        .collect();
    let configured_enforcing = realm
        .policy
        .bundles
        .iter()
        .find(|bundle| bundle.mode == "enforce")
        .map(|bundle| bundle.name.as_str());
    match active.as_slice() {
        [] => Ok(()),
        [stored] if configured_enforcing == Some(stored.name.as_str()) => Ok(()),
        [stored] => {
            let configured = configured_enforcing
                .map(|name| format!("configured enforcing bundle {name}"))
                .unwrap_or_else(|| "no configured enforcing bundle".to_string());
            bail!(
                "realm {} has enforcement-mode drift: storage has active policy bundle {} (record id {}), but {}; restore config or stop qidd writers and run `qidd policy apply --realm {}` with the same config for an intentional update, then restart; startup neither silently keeps nor deletes the stored bundle",
                realm.id,
                stored.name,
                stored.id,
                configured,
                realm.id
            );
        }
        many => {
            let stored_list = many
                .iter()
                .map(|bundle| format!("{} (record id {})", bundle.name, bundle.id))
                .collect::<Vec<_>>()
                .join(", ");
            let configured = configured_enforcing
                .map(|name| format!("configured enforcing bundle {name}"))
                .unwrap_or_else(|| "no configured enforcing bundle".to_string());
            let records = many
                .iter()
                .map(|bundle| bundle.id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "realm {} has enforcement-mode drift: storage has multiple active policy bundles {}, but configuration allows at most one enforcing bundle and names {}; restore config or stop qidd writers and run `qidd policy apply --realm {}` with the same config for an intentional update, then restart; startup neither silently keeps nor deletes stored bundles {}",
                realm.id,
                stored_list,
                configured,
                realm.id,
                records
            );
        }
    }
}

pub(crate) async fn configured_policy_bundle_set(
    config_path: &Path,
    realm: &RealmConfig,
) -> anyhow::Result<Vec<PolicyBundle>> {
    let mut bundles = Vec::with_capacity(realm.policy.bundles.len());
    for bundle_config in &realm.policy.bundles {
        bundles.push(configured_policy_bundle(config_path, realm, bundle_config).await?);
    }
    Ok(bundles)
}

async fn configured_policy_bundle(
    config_path: &Path,
    realm: &RealmConfig,
    bundle_config: &PolicyBundleConfig,
) -> anyhow::Result<PolicyBundle> {
    let compiled_json = read_policy_bundle_source(config_path, &bundle_config.source)
        .await
        .with_context(|| {
            format!(
                "failed to read configured policy bundle {} in realm {}",
                bundle_config.name, realm.id
            )
        })?;
    Ok(PolicyBundle {
        id: format!("{}:{}", realm.id, bundle_config.name),
        realm_id: realm.id.clone(),
        name: bundle_config.name.clone(),
        source_hash: stable_source_hash(&compiled_json),
        compiled_json,
        version: 1,
        active: bundle_config.mode == "enforce",
    })
}

async fn seed_policy_bundle(
    repo: &AnyRepository,
    config_path: &Path,
    realm: &RealmConfig,
    bundle_config: &PolicyBundleConfig,
) -> anyhow::Result<()> {
    let expected = configured_policy_bundle(config_path, realm, bundle_config).await?;
    let existing = repo
        .list_policy_bundles(&RealmId::from(realm.id.clone()))
        .await
        .with_context(|| format!("failed to list policy bundles in realm {}", realm.id))?
        .into_iter()
        .find(|bundle| bundle.name == bundle_config.name);
    match existing {
        // Idempotence includes runtime enforcement state; the hash is only
        // a fingerprint (algorithm-rotated to SHA-256), so legacy 16-hex
        // fingerprints still match the same stored document.
        Some(bundle)
            if bundle.compiled_json == expected.compiled_json
                && bundle.active == expected.active => {}
        Some(bundle) => {
            bail!(
                "configured policy bundle {} in realm {} has content or enforcement-mode drift from storage record {}; restore config or stop qidd writers and run `qidd policy apply --realm {}` with the same config for an intentional update, then restart",
                bundle_config.name,
                realm.id,
                bundle.id,
                realm.id
            );
        }
        None => {
            repo.create_policy_bundle(&expected)
                .await
                .with_context(|| {
                    format!(
                        "failed to create configured policy bundle {} in realm {}",
                        bundle_config.name, realm.id
                    )
                })?;
        }
    }
    Ok(())
}

async fn read_policy_bundle_source(
    config_path: &Path,
    source: &str,
) -> anyhow::Result<serde_json::Value> {
    let path = qid_policy::resolve_policy_bundle_path(config_path, source)
        .map_err(|e| anyhow::anyhow!(e))?;
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read policy bundle {}", path.display()))?;
    let value = qid_policy::parse_native_policy_bundle(&raw)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("failed to parse policy bundle {}", path.display()))?;
    Ok(value)
}

fn stable_source_hash(value: &serde_json::Value) -> String {
    let digest = Sha256::digest(value.to_string().as_bytes());
    format!("{digest:x}")
}

pub(super) fn static_client_to_model(realm_id: &str, config: &StaticClientConfig) -> Client {
    Client {
        id: config.registration_id(realm_id),
        realm_id: realm_id.to_string(),
        client_id: config.client_id.clone(),
        client_type: config.client_type.clone(),
        token_endpoint_auth_method: config.token_endpoint_auth_method.clone(),
        client_secret_hash: config.client_secret_hash.clone().or_else(|| {
            config
                .client_secret
                .as_deref()
                .map(qid_core::util::client_secret_hash)
        }),
        mtls_certificate_thumbprints: config.mtls_certificate_thumbprints.clone(),
        jwks: config.jwks.clone(),
        redirect_uris: config.redirect_uris.clone(),
        grant_types: config.grant_types.clone(),
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

pub(super) fn client_matches_static_config(existing: &Client, expected: &Client) -> bool {
    existing.realm_id == expected.realm_id
        && existing.client_id == expected.client_id
        && existing.client_type == expected.client_type
        && existing.token_endpoint_auth_method == expected.token_endpoint_auth_method
        && existing.client_secret_hash == expected.client_secret_hash
        && existing.mtls_certificate_thumbprints == expected.mtls_certificate_thumbprints
        && existing.jwks == expected.jwks
        && existing.redirect_uris == expected.redirect_uris
        && existing.grant_types == expected.grant_types
}
