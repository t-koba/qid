use async_trait::async_trait;

use super::*;

#[async_trait]
impl WorkloadRepository for FileRepository {
    async fn create_workload_identity(&self, wi: &WorkloadIdentity) -> QidResult<()> {
        self.put_record(
            |s| &mut s.workload_identities,
            |store| {
                crate::ownership::ensure_same_binding(
                    store
                        .workload_identities
                        .get(&wi.id)
                        .map(|stored| (&stored.realm_id, &stored.spiffe_id)),
                    (&wi.realm_id, &wi.spiffe_id),
                    crate::domain::conflict::workload_identity_other_identity,
                )?;
                if store.workload_identities.values().any(|stored| {
                    stored.id != wi.id
                        && stored.realm_id == wi.realm_id
                        && stored.spiffe_id == wi.spiffe_id
                }) {
                    return Err(QidError::BadRequest {
                        message: crate::domain::conflict::spiffe_identity_registered(),
                    });
                }
                Ok(Some((wi.id.clone(), wi.clone())))
            },
        )
        .await
    }

    async fn get_workload_identity_by_spiffe(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> QidResult<Option<WorkloadIdentity>> {
        let store = self.store.read().await;
        Ok(store
            .workload_identities
            .values()
            .find(|wi| wi.realm_id == realm_id.0 && wi.spiffe_id == spiffe_id)
            .cloned())
    }

    async fn list_workload_identities(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<WorkloadIdentity>> {
        let store = self.store.read().await;
        let mut identities: Vec<_> = store
            .workload_identities
            .values()
            .filter(|wi| wi.realm_id == realm_id.0)
            .cloned()
            .collect();
        identities.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(identities)
    }

    async fn delete_workload_identity(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        self.commit_change(|store| {
            let rows = &mut store.workload_identities;
            if rows.get(id).is_none_or(|wi| wi.realm_id != realm_id.0) {
                return Err(QidError::NotFound {
                    resource: crate::domain::resource::workload_identity(id),
                });
            }
            let removed = rows.remove_entry(id);
            Ok((
                (),
                Some(move |store: &mut Store, ()| store.workload_identities.extend(removed)),
            ))
        })
        .await
    }

    async fn store_workload_certificate(&self, certificate: &WorkloadCertificate) -> QidResult<()> {
        certificate.validate()?;
        self.put_record(
            |s| &mut s.workload_certificates,
            |store| {
                let workload = store.workload_identities.get(&certificate.workload_id);
                certificate
                    .validate_workload_identity_binding(workload.map(|workload| {
                        (workload.realm_id.as_str(), workload.spiffe_id.as_str())
                    }))?;
                if store
                    .workload_certificates
                    .get(&certificate.id)
                    .is_some_and(|stored| stored.revoked_at.is_some())
                {
                    return Err(QidError::Conflict {
                        message: crate::domain::conflict::workload_certificate_conflict(),
                    });
                }
                crate::ownership::ensure_same_binding(
                    store
                        .workload_certificates
                        .get(&certificate.id)
                        .map(|stored| (&stored.realm_id, &stored.workload_id, &stored.spiffe_id)),
                    (
                        &certificate.realm_id,
                        &certificate.workload_id,
                        &certificate.spiffe_id,
                    ),
                    crate::domain::conflict::workload_certificate_conflict,
                )?;
                if store.workload_certificates.values().any(|stored| {
                    stored.id != certificate.id
                        && stored.realm_id == certificate.realm_id
                        && stored.x5t_s256 == certificate.x5t_s256
                }) {
                    return Err(QidError::BadRequest {
                        message: crate::domain::conflict::workload_certificate_thumbprint(),
                    });
                }
                Ok(Some((certificate.id.clone(), certificate.clone())))
            },
        )
        .await
    }

    async fn list_workload_certificates(
        &self,
        realm_id: &RealmId,
        workload_id: Option<&str>,
    ) -> QidResult<Vec<WorkloadCertificate>> {
        let store = self.store.read().await;
        let mut certificates = store
            .workload_certificates
            .values()
            .filter(|certificate| {
                certificate.realm_id == realm_id.0
                    && workload_id.is_none_or(|id| certificate.workload_id == id)
            })
            .cloned()
            .collect::<Vec<_>>();
        certificates.sort_by(|a, b| b.not_after.cmp(&a.not_after).then_with(|| a.id.cmp(&b.id)));
        Ok(certificates)
    }

    async fn has_eligible_cert(&self, workload: &WorkloadIdentity, now: u64) -> QidResult<bool> {
        let store = self.store.read().await;
        Ok(store
            .workload_certificates
            .values()
            .any(|cert| cert.is_eligible_for(workload, now)))
    }

    async fn revoke_workload_certificate(
        &self,
        realm_id: &RealmId,
        id: &str,
        revoked_at: u64,
    ) -> QidResult<()> {
        self.put_record(
            |s| &mut s.workload_certificates,
            |store| {
                let mut updated = store
                    .workload_certificates
                    .get(id)
                    .filter(|certificate| certificate.realm_id == realm_id.0)
                    .cloned()
                    .ok_or_else(|| QidError::NotFound {
                        resource: crate::domain::resource::workload_certificate(id),
                    })?;
                updated.revoked_at = Some(revoked_at);
                updated.validate()?;
                Ok(Some((id.to_owned(), updated)))
            },
        )
        .await
    }
}
