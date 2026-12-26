use async_trait::async_trait;

use super::*;

#[async_trait]
impl CredentialRepository for FileRepository {
    async fn get_webauthn_credentials(&self, user_id: &str) -> QidResult<Vec<WebAuthnCredential>> {
        let mut stored = self
            .map_get(|store| store.webauthn_credentials.get(user_id))
            .await
            .unwrap_or_default();
        stored.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(stored)
    }

    async fn store_webauthn_credential(&self, cred: &WebAuthnCredential) -> QidResult<()> {
        let cred = cred.clone();
        self.commit_change(move |store| {
            let rows = &mut store.webauthn_credentials;
            reject_duplicate_id(
                rows.values()
                    .flatten()
                    .any(|c| c.id == cred.id || c.credential_id == cred.credential_id),
                || crate::domain::conflict::webauthn_credential_conflict(&cred.id),
            )?;
            let user = cred.user_id.clone();
            let fresh = !rows.contains_key(&user);
            rows.entry(user.clone()).or_default().push(cred);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    if fresh {
                        store.webauthn_credentials.remove(&user);
                    } else if let Some(rows) = store.webauthn_credentials.get_mut(&user) {
                        rows.pop();
                    }
                }),
            ))
        })
        .await
    }

    async fn accept_webauthn_credential_counter(
        &self,
        user_id: &str,
        id: &str,
        credential_id: &[u8],
        counter: u64,
    ) -> QidResult<bool> {
        let (user, id, raw) = (user_id.to_owned(), id.to_owned(), credential_id.to_owned());
        self.commit_change(move |store| {
            let Some(cred) = store
                .webauthn_credentials
                .get_mut(&user)
                .into_iter()
                .flatten()
                .find(|c| c.id == id && c.credential_id == raw)
            else {
                return Ok((false, None));
            };
            if counter <= cred.counter {
                return Ok((cred.counter == 0, None));
            }
            let previous = std::mem::replace(&mut cred.counter, counter);
            Ok((
                true,
                Some(move |store: &mut Store, _| {
                    if let Some(cred) = store
                        .webauthn_credentials
                        .get_mut(&user)
                        .into_iter()
                        .flatten()
                        .find(|c| c.id == id)
                    {
                        cred.counter = previous;
                    }
                }),
            ))
        })
        .await
    }

    async fn delete_webauthn_credential(&self, user_id: &str, id: &str) -> QidResult<()> {
        let (user, id) = (user_id.to_owned(), id.to_owned());
        self.commit_change(move |store| {
            let Some(rows) = store.webauthn_credentials.get_mut(&user) else {
                return Ok(((), None));
            };
            let Some(index) = rows.iter().position(|c| c.id == id) else {
                return Ok(((), None));
            };
            let removed = rows.remove(index);
            if rows.is_empty() {
                store.webauthn_credentials.remove(&user);
            }
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    store
                        .webauthn_credentials
                        .entry(user)
                        .or_default()
                        .insert(index, removed);
                }),
            ))
        })
        .await
    }

    async fn store_totp_credential(&self, cred: &TotpCredential) -> QidResult<()> {
        let mut cred = cred.clone();
        self.put_record(
            |s| &mut s.totp_credentials,
            move |store| {
                let incumbent = store.totp_credentials.get(&cred.id).or_else(|| {
                    store
                        .totp_credentials
                        .values()
                        .find(|stored| stored.user_id == cred.user_id)
                });
                crate::ownership::ensure_same_binding(
                    incumbent.map(|stored| (stored.id.as_str(), stored.user_id.as_str())),
                    (cred.id.as_str(), cred.user_id.as_str()),
                    || "TOTP credential ID or user already exists".into(),
                )?;
                if let Some(old) = incumbent {
                    cred.last_used_step = old.last_used_step.max(cred.last_used_step);
                }
                Ok(Some((cred.id.clone(), cred)))
            },
        )
        .await
    }

    async fn get_totp_credential(&self, user_id: &str) -> QidResult<Option<TotpCredential>> {
        Ok(self
            .map_get(|store| {
                store
                    .totp_credentials
                    .values()
                    .find(|c| c.user_id == user_id)
            })
            .await)
    }

    async fn consume_totp_step(&self, cred: &TotpCredential, step: u64) -> QidResult<bool> {
        let (id, user) = (cred.id.clone(), cred.user_id.clone());
        self.commit_change(move |store| {
            let Some(stored) = store
                .totp_credentials
                .get_mut(&id)
                .filter(|c| c.user_id == user && c.last_used_step < Some(step))
            else {
                return Ok((false, None));
            };
            let previous = stored.last_used_step.replace(step);
            Ok((
                true,
                Some(move |store: &mut Store, _| {
                    if let Some(row) = store.totp_credentials.get_mut(&id) {
                        row.last_used_step = previous;
                    }
                }),
            ))
        })
        .await
    }
}
