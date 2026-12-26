use async_trait::async_trait;

use super::*;

#[async_trait]
impl SaasRepository for FileRepository {
    async fn list_saas_tenant_ids(&self) -> QidResult<Vec<String>> {
        let store = self.store.read().await;
        let mut tenant_ids = std::collections::BTreeSet::new();
        tenant_ids.extend(
            store
                .custom_domains
                .values()
                .map(|domain| domain.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .ciam_brands
                .values()
                .map(|brand| brand.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .app_catalog_entries
                .values()
                .map(|entry| entry.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .marketplace_connectors
                .values()
                .map(|connector| connector.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .usage_billing_events
                .values()
                .map(|event| event.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .compliance_evidence_packs
                .values()
                .map(|pack| pack.tenant_id.clone()),
        );
        tenant_ids.extend(
            store
                .delegated_tenant_admins
                .values()
                .map(|admin| admin.tenant_id.clone()),
        );
        Ok(tenant_ids.into_iter().collect())
    }

    async fn store_custom_domain(&self, domain: &CustomDomain) -> QidResult<()> {
        domain.validate()?;
        self.put_record(
            |s| &mut s.custom_domains,
            |store| {
                crate::domain::validate_realm_placement(
                    store
                        .realm_tenants
                        .get(&domain.realm_id)
                        .map(String::as_str),
                    &domain.tenant_id,
                    crate::domain::resource::CUSTOM_DOMAIN,
                )?;
                if store.custom_domains.values().any(|stored| {
                    stored.id != domain.id && stored.hostname.eq_ignore_ascii_case(&domain.hostname)
                }) {
                    return Err(QidError::Storage {
                        message: "custom domain hostname already exists".to_string(),
                    });
                }
                crate::ownership::ensure_same_binding(
                    store
                        .custom_domains
                        .get(&domain.id)
                        .map(|existing| &existing.tenant_id),
                    &domain.tenant_id,
                    crate::domain::conflict::custom_domain_other_tenant,
                )?;
                let mut stored = domain.clone();
                if let Some(existing) = store.custom_domains.get(&domain.id) {
                    stored.realm_id.clone_from(&existing.realm_id);
                }
                Ok(Some((stored.id.clone(), stored)))
            },
        )
        .await
    }

    async fn list_custom_domains(&self, tenant_id: &str) -> QidResult<Vec<CustomDomain>> {
        let store = self.store.read().await;
        let mut domains: Vec<_> = store
            .custom_domains
            .values()
            .filter(|domain| domain.tenant_id == tenant_id)
            .cloned()
            .collect();
        domains.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(domains)
    }

    async fn delete_custom_domain(&self, tenant_id: &str, id: &str) -> QidResult<()> {
        self.remove_where(
            id,
            |store| &mut store.custom_domains,
            |row| row.tenant_id == tenant_id,
        )
        .await
    }

    async fn store_ciam_brand(&self, brand: &CiamBrand) -> QidResult<()> {
        brand.validate()?;
        self.put_record(
            |s| &mut s.ciam_brands,
            |store| {
                crate::domain::validate_realm_placement(
                    store.realm_tenants.get(&brand.realm_id).map(String::as_str),
                    &brand.tenant_id,
                    crate::domain::resource::CIAM_BRAND,
                )?;
                crate::ownership::ensure_same_binding(
                    store
                        .ciam_brands
                        .get(&brand.id)
                        .map(|existing| &existing.tenant_id),
                    &brand.tenant_id,
                    crate::domain::conflict::ciam_brand_other_tenant,
                )?;
                let mut stored = brand.clone();
                if let Some(existing) = store.ciam_brands.get(&brand.id) {
                    stored.realm_id.clone_from(&existing.realm_id);
                }
                Ok(Some((stored.id.clone(), stored)))
            },
        )
        .await
    }

    async fn list_ciam_brands(&self, tenant_id: &str) -> QidResult<Vec<CiamBrand>> {
        let store = self.store.read().await;
        let mut brands: Vec<_> = store
            .ciam_brands
            .values()
            .filter(|brand| brand.tenant_id == tenant_id)
            .cloned()
            .collect();
        brands.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(brands)
    }

    async fn delete_ciam_brand(&self, tenant_id: &str, id: &str) -> QidResult<()> {
        self.remove_where(
            id,
            |store| &mut store.ciam_brands,
            |row| row.tenant_id == tenant_id,
        )
        .await
    }

    async fn store_app_catalog_entry(&self, entry: &AppCatalogEntry) -> QidResult<()> {
        self.put_record(
            |s| &mut s.app_catalog_entries,
            |store| {
                crate::domain::validate_app_catalog_entry(
                    entry,
                    crate::domain::AppCatalogFacts {
                        realm_tenant: store.realm_tenants.get(&entry.realm_id).map(String::as_str),
                        oidc_client_exists: entry.oidc_client_id.as_ref().is_some_and(|id| {
                            store.clients.values().any(|client| {
                                client.realm_id == entry.realm_id && client.client_id == *id
                            })
                        }),
                        connector: entry
                            .marketplace_connector_id
                            .as_ref()
                            .and_then(|id| store.marketplace_connectors.get(id))
                            .map(|connector| crate::domain::AppCatalogConnectorFacts {
                                tenant_id: &connector.tenant_id,
                                connector_type: connector.connector_type.clone(),
                                saml_entity_id: connector.config_json["entity_id"].as_str(),
                            }),
                    },
                )?;
                reject_duplicate_id(store.app_catalog_entries.contains_key(&entry.id), || {
                    crate::domain::conflict::app_catalog_entry()
                })?;
                Ok(Some((entry.id.clone(), entry.clone())))
            },
        )
        .await
    }

    async fn list_app_catalog_entries(&self, tenant_id: &str) -> QidResult<Vec<AppCatalogEntry>> {
        let store = self.store.read().await;
        let mut entries: Vec<_> = store
            .app_catalog_entries
            .values()
            .filter(|entry| entry.tenant_id == tenant_id)
            .cloned()
            .collect();
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(entries)
    }

    async fn delete_app_catalog_entry(&self, tenant_id: &str, id: &str) -> QidResult<()> {
        self.remove_where(
            id,
            |store| &mut store.app_catalog_entries,
            |row| row.tenant_id == tenant_id,
        )
        .await
    }

    async fn store_marketplace_connector(&self, connector: &MarketplaceConnector) -> QidResult<()> {
        connector.validate()?;
        self.insert_id_if_absent(
            |store| &mut store.marketplace_connectors,
            connector.id.clone(),
            connector.clone(),
            crate::domain::conflict::marketplace_connector,
        )
        .await
    }

    async fn list_marketplace_connectors(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<MarketplaceConnector>> {
        let store = self.store.read().await;
        let mut connectors: Vec<_> = store
            .marketplace_connectors
            .values()
            .filter(|connector| connector.tenant_id == tenant_id)
            .cloned()
            .collect();
        connectors.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(connectors)
    }

    async fn delete_marketplace_connector(&self, tenant_id: &str, id: &str) -> QidResult<()> {
        self.commit_change(|store| {
            if store
                .marketplace_connectors
                .get(id)
                .is_none_or(|c| c.tenant_id != tenant_id)
            {
                return Ok(((), None));
            }
            if store
                .app_catalog_entries
                .values()
                .any(|entry| entry.marketplace_connector_id.as_deref() == Some(id))
            {
                return Err(crate::domain::marketplace_connector_referenced());
            }
            let removed = store.marketplace_connectors.remove_entry(id);
            Ok((
                (),
                Some(move |store: &mut Store, ()| store.marketplace_connectors.extend(removed)),
            ))
        })
        .await
    }

    async fn store_usage_billing_event(&self, event: &UsageBillingEvent) -> QidResult<()> {
        event.validate()?;
        self.put_record(
            |s| &mut s.usage_billing_events,
            |store| {
                reject_duplicate_id(store.usage_billing_events.contains_key(&event.id), || {
                    crate::domain::conflict::usage_billing_event()
                })?;
                if store.usage_billing_events.values().any(|stored| {
                    stored.tenant_id == event.tenant_id
                        && stored.idempotency_key == event.idempotency_key
                }) {
                    return Err(QidError::Storage {
                        message: "usage billing idempotency key already exists for tenant"
                            .to_string(),
                    });
                }
                Ok(Some((event.id.clone(), event.clone())))
            },
        )
        .await
    }

    async fn list_usage_billing_events(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> QidResult<Vec<UsageBillingEvent>> {
        let store = self.store.read().await;
        let mut events: Vec<_> = store
            .usage_billing_events
            .values()
            .filter(|event| event.tenant_id == tenant_id)
            .cloned()
            .collect();
        events.sort_by(|a, b| {
            b.occurred_at
                .cmp(&a.occurred_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        events.truncate(limit);
        Ok(events)
    }

    async fn store_compliance_evidence_pack(&self, pack: &ComplianceEvidencePack) -> QidResult<()> {
        pack.validate()?;
        self.insert_id_if_absent(
            |store| &mut store.compliance_evidence_packs,
            pack.id.clone(),
            pack.clone(),
            crate::domain::conflict::compliance_evidence_pack,
        )
        .await
    }

    async fn list_compliance_evidence_packs(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<ComplianceEvidencePack>> {
        let store = self.store.read().await;
        let mut packs: Vec<_> = store
            .compliance_evidence_packs
            .values()
            .filter(|pack| pack.tenant_id == tenant_id)
            .cloned()
            .collect();
        packs.sort_by(|a, b| {
            b.generated_at
                .cmp(&a.generated_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(packs)
    }

    async fn store_delegated_tenant_admin(&self, admin: &DelegatedTenantAdmin) -> QidResult<()> {
        admin.validate()?;
        self.put_record(
            |s| &mut s.delegated_tenant_admins,
            |store| {
                crate::domain::validate_delegated_admin_realms(
                    &admin.tenant_id,
                    admin
                        .allowed_realm_ids
                        .iter()
                        .map(|realm_id| store.realm_tenants.get(realm_id).map(String::as_str)),
                )?;
                let existing = store.delegated_tenant_admins.get(&admin.id);
                crate::ownership::ensure_same_binding(
                    existing.map(|existing| (&existing.tenant_id, !existing.revoked)),
                    (&admin.tenant_id, true),
                    crate::domain::conflict::delegated_admin_foreign_or_revoked,
                )?;
                Ok(Some((admin.id.clone(), admin.clone())))
            },
        )
        .await
    }

    async fn list_delegated_tenant_admins(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<DelegatedTenantAdmin>> {
        let store = self.store.read().await;
        let mut admins = store
            .delegated_tenant_admins
            .values()
            .filter(|admin| admin.tenant_id == tenant_id)
            .cloned()
            .collect::<Vec<_>>();
        admins.sort_by(|a, b| {
            b.granted_at
                .cmp(&a.granted_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(admins)
    }

    async fn revoke_delegated_tenant_admin(&self, tenant_id: &str, id: &str) -> QidResult<()> {
        let found = self
            .set_tenant_field(
                tenant_id,
                id,
                |s| &mut s.delegated_tenant_admins,
                |a| (&a.tenant_id, &mut a.revoked),
                true,
            )
            .await?;
        crate::ownership::ensure_row_present(u64::from(found), || {
            crate::domain::resource::delegated_tenant_admin(id)
        })
    }
}
