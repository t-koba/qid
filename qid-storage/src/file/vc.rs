use async_trait::async_trait;
use std::cmp::Ordering;

use super::*;

fn sort_by_status_list_index(records: &mut [VcCredentialStatusRecord]) {
    records.sort_by(|a, b| match (a.status_list_index, b.status_list_index) {
        (Some(left), Some(right)) => left
            .cmp(&right)
            .then_with(|| a.issued_at.cmp(&b.issued_at))
            .then_with(|| a.credential_id.cmp(&b.credential_id)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a
            .issued_at
            .cmp(&b.issued_at)
            .then_with(|| a.credential_id.cmp(&b.credential_id)),
    });
}

#[async_trait]
impl VcRepository for FileRepository {
    async fn store_vc_credential_status(&self, status: &VcCredentialStatusRecord) -> QidResult<()> {
        self.put_record(
            |s| &mut s.vc_credential_statuses,
            |store| {
                if store
                    .vc_credential_statuses
                    .contains_key(&status.credential_id)
                {
                    return Err(QidError::Storage {
                        message: format!("duplicate vc credential status {}", status.credential_id),
                    });
                }
                let mut assigned = status.clone();
                if assigned.status_list_index.is_none() {
                    let next = store
                        .vc_credential_statuses
                        .values()
                        .filter(|record| record.issuer == assigned.issuer)
                        .filter_map(|record| record.status_list_index)
                        .max()
                        .map(|index| index + 1)
                        .unwrap_or(0);
                    assigned.status_list_index = Some(next);
                }
                Ok(Some((assigned.credential_id.clone(), assigned)))
            },
        )
        .await
    }

    async fn get_vc_credential_status(
        &self,
        credential_id: &str,
    ) -> QidResult<Option<VcCredentialStatusRecord>> {
        let store = self.store.read().await;
        Ok(store.vc_credential_statuses.get(credential_id).cloned())
    }

    async fn revoke_vc_credential(
        &self,
        credential_id: &str,
        reason: &str,
        revoked_at: u64,
    ) -> QidResult<()> {
        self.put_record(
            |s| &mut s.vc_credential_statuses,
            |store| {
                let Some(mut status) = store.vc_credential_statuses.get(credential_id).cloned()
                else {
                    return Err(QidError::NotFound {
                        resource: crate::domain::resource::vc_credential_status(),
                    });
                };
                status.revoked = true;
                status.revocation_reason = Some(reason.to_string());
                status.revoked_at = Some(revoked_at);
                Ok(Some((credential_id.to_owned(), status)))
            },
        )
        .await
    }

    async fn list_vc_credential_statuses_by_issuer(
        &self,
        issuer: &str,
    ) -> QidResult<Vec<VcCredentialStatusRecord>> {
        let store = self.store.read().await;
        let mut records: Vec<VcCredentialStatusRecord> = store
            .vc_credential_statuses
            .values()
            .filter(|record| record.issuer == issuer)
            .cloned()
            .collect();
        drop(store);
        sort_by_status_list_index(&mut records);
        Ok(records)
    }
}
