use async_trait::async_trait;

use super::*;
use crate::oidc_continuation as state;

impl Store {
    fn admin_for(&self, tenant: &str, subject: &str) -> Option<&Admin> {
        self.admins
            .values()
            .find(|a| a.tenant_id == tenant && a.subject == subject)
    }
}

#[async_trait]
impl AdminRepository for FileRepository {
    async fn get_admin(&self, tenant_id: &str, subject: &str) -> QidResult<Option<Admin>> {
        Ok(self
            .map_get(|store| store.admin_for(tenant_id, subject))
            .await)
    }

    async fn get_admin_by_id(&self, id: &str) -> QidResult<Option<Admin>> {
        Ok(self.map_get(|store| store.admins.get(id)).await)
    }

    async fn upsert_admin(&self, admin: &Admin) -> QidResult<()> {
        let admin = admin.clone();
        self.put_record(
            |s| &mut s.admins,
            move |store| {
                crate::ownership::ensure_same_binding(
                    store
                        .admins
                        .get(&admin.id)
                        .map(|a| (&a.tenant_id, &a.subject)),
                    (&admin.tenant_id, &admin.subject),
                    || crate::domain::conflict::admin_other_identity(&admin.id),
                )?;
                let row = match store.admin_for(&admin.tenant_id, &admin.subject) {
                    Some(old) => Admin {
                        roles: admin.roles,
                        ..old.clone()
                    },
                    None => admin,
                };
                Ok(Some((row.id.clone(), row)))
            },
        )
        .await
    }

    async fn get_admin_elevation(&self, id: &str) -> QidResult<Option<AdminElevation>> {
        Ok(self.map_get(|store| store.admin_elevations.get(id)).await)
    }

    async fn store_admin_elevation(&self, elevation: &AdminElevation) -> QidResult<()> {
        let elevation = elevation.clone();
        self.commit_change(move |store| {
            reject_duplicate_id(store.admin_elevations.contains_key(&elevation.id), || {
                crate::domain::conflict::admin_elevation(&elevation.id)
            })?;
            let key = (elevation.elevation_expires_at, elevation.id.clone());
            store.admin_elevation_expiries.insert(key.clone());
            store
                .admin_elevations
                .insert(elevation.id.clone(), elevation);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store.admin_elevations.remove(&key.1);
                    store.admin_elevation_expiries.remove(&key);
                }),
            ))
        })
        .await
    }

    async fn cleanup_expired_admin_elevations(&self, now: u64, limit: u32) -> QidResult<u64> {
        state::validate_cleanup(now, limit)?;
        let repo = self.clone();
        tokio::spawn(async move {
            let save_guard = repo.save_lock.lock().await;
            let mut store = repo.store.write().await;
            // Validation bounds now to i64::MAX, so the next expiry cannot
            // overflow. Its exclusive bound includes every id expiring at now.
            let mut oldest = Vec::new();
            // Validate the complete batch before mutating either structure.
            for (expiry, id) in store
                .admin_elevation_expiries
                .range(..(now + 1, String::new()))
                .take(limit as usize)
            {
                #[cfg(test)]
                repo.admin_elevation_cleanup_visits
                    .fetch_add(1, Ordering::Relaxed);
                if !store
                    .admin_elevations
                    .get(id)
                    .is_some_and(|row| row.id == *id && row.elevation_expires_at == *expiry)
                {
                    return Err(QidError::Internal {
                        message: "admin elevation index is inconsistent".into(),
                    });
                }
                oldest.push((*expiry, id.clone()));
            }
            let removed: Vec<_> = oldest
                .into_iter()
                .filter_map(|entry| {
                    store.admin_elevation_expiries.remove(&entry);
                    let (_, id) = entry;
                    store.admin_elevations.remove(&id).map(|row| (id, row))
                })
                .collect();
            let deleted = removed.len() as u64;
            if deleted == 0 {
                return Ok(0);
            }
            let written = async {
                let content = encode_store_document(&store)?;
                repo.write_store_content_locked(&save_guard, &content).await
            }
            .await;
            if let Err(error) = written {
                for (id, row) in removed {
                    store
                        .admin_elevation_expiries
                        .insert((row.elevation_expires_at, id.clone()));
                    store.admin_elevations.insert(id, row);
                }
                return Err(error);
            }
            Ok(deleted)
        })
        .await
        .map_err(|_| QidError::Internal {
            message: "admin elevation cleanup task failed".into(),
        })?
    }

    async fn get_admin_approval(&self, id: &str) -> QidResult<Option<AdminApproval>> {
        Ok(self.map_get(|store| store.admin_approvals.get(id)).await)
    }

    async fn store_admin_approval(&self, approval: &AdminApproval) -> QidResult<()> {
        self.insert_id_if_absent(
            |store| &mut store.admin_approvals,
            approval.id.clone(),
            approval.clone(),
            || crate::domain::conflict::admin_approval(&approval.id),
        )
        .await
    }

    async fn consume_admin_approval_if_unconsumed(&self, id: &str) -> QidResult<bool> {
        let id = id.to_owned();
        self.commit_change(move |store| {
            let Some(approval) = store.admin_approvals.get_mut(&id).filter(|a| !a.consumed) else {
                return Ok((false, None));
            };
            approval.consumed = true;
            Ok((
                true,
                Some(move |store: &mut Store, _| {
                    if let Some(approval) = store.admin_approvals.get_mut(&id) {
                        approval.consumed = false;
                    }
                }),
            ))
        })
        .await
    }
}
