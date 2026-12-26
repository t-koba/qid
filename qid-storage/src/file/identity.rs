use super::*;
use std::ops::Bound::{Excluded, Unbounded};

type Key = (String, String);

#[derive(Debug, Clone, Default)]
pub(super) struct IdentityIndex {
    ids: BTreeSet<Key>,
    aliases: BTreeMap<Key, String>,
}

impl IdentityIndex {
    fn insert(&mut self, realm: &str, id: &str, alias: Option<&str>) -> bool {
        if !id.trim().is_empty() {
            self.ids.insert((realm.into(), id.into()));
        }
        alias.is_none_or(|value| {
            self.aliases
                .insert((realm.into(), value.into()), id.into())
                .is_none()
        })
    }

    fn remove(&mut self, realm: String, id: String, alias: Option<String>) {
        self.ids.remove(&(realm.clone(), id));
        if let Some(value) = alias {
            self.aliases.remove(&(realm, value));
        }
    }

    pub(super) fn owner(&self, realm: &str, alias: &str) -> Option<&String> {
        self.aliases.get(&(realm.into(), alias.into()))
    }

    pub(super) fn page(
        &self,
        realm: &str,
        after: Option<&str>,
        limit: usize,
        aliases: bool,
    ) -> Vec<String> {
        let range = (
            Excluded((realm.to_owned(), after.unwrap_or_default().to_owned())),
            Unbounded,
        );
        fn collect<'a>(
            keys: impl Iterator<Item = &'a Key>,
            realm: &str,
            limit: usize,
        ) -> Vec<String> {
            keys.take_while(|(r, _)| r == realm)
                .filter(|(_, value)| !value.trim().is_empty())
                .take(limit)
                .map(|(_, value)| value.clone())
                .collect()
        }
        if aliases {
            collect(self.aliases.range(range).map(|(key, _)| key), realm, limit)
        } else {
            collect(self.ids.range(range), realm, limit)
        }
    }
}

impl Store {
    pub(super) fn rebuild_identity_indexes(&mut self) -> QidResult<()> {
        self.user_index = IdentityIndex::default();
        for (key, user) in &self.users {
            if key != &user.id
                || crate::domain::validate_lockout(user).is_err()
                || !self
                    .user_index
                    .insert(&user.realm_id, &user.id, user.email.as_deref())
            {
                return Err(QidError::Config {
                    message: "invalid user binding, lockout or duplicate realm email".into(),
                });
            }
        }
        if self
            .credentials_password
            .iter()
            .any(|(key, cred)| key != &cred.user_id || !self.users.contains_key(key))
        {
            return Err(QidError::Config {
                message: "invalid password credential binding".into(),
            });
        }
        let mut subjects = std::collections::HashSet::new();
        for (key, wi) in &self.workload_identities {
            if key != &wi.id || !subjects.insert((&wi.realm_id, &wi.spiffe_id)) {
                return Err(QidError::Config {
                    message: "invalid workload binding or duplicate realm SPIFFE ID".into(),
                });
            }
        }
        // Certificate history survives removal or reassignment of its identity.
        let mut thumbprints = std::collections::HashSet::new();
        for (key, cert) in &self.workload_certificates {
            if key != &cert.id || !thumbprints.insert((&cert.realm_id, &cert.x5t_s256)) {
                return Err(QidError::Config {
                    message: "invalid certificate binding or duplicate realm thumbprint".into(),
                });
            }
        }
        self.service_account_index = IdentityIndex::default();
        for (key, sa) in &self.service_accounts {
            if key != &sa.id
                || !self
                    .service_account_index
                    .insert(&sa.realm_id, &sa.id, Some(&sa.client_id))
            {
                return Err(QidError::Config {
                    message: "invalid service account binding or duplicate realm client".into(),
                });
            }
        }
        Ok(())
    }

    pub(super) fn put_user(&mut self, user: User) {
        self.remove_user(&user.id);
        self.user_index
            .insert(&user.realm_id, &user.id, user.email.as_deref());
        self.users.insert(user.id.clone(), user);
    }

    pub(super) fn remove_user(&mut self, id: &str) {
        if let Some(old) = self.users.remove(id) {
            self.user_index.remove(old.realm_id, old.id, old.email);
        }
    }

    pub(super) fn put_service_account(&mut self, sa: ServiceAccount) {
        self.remove_service_account(&sa.id);
        self.service_account_index
            .insert(&sa.realm_id, &sa.id, Some(&sa.client_id));
        self.service_accounts.insert(sa.id.clone(), sa);
    }

    pub(super) fn remove_service_account(&mut self, id: &str) {
        if let Some(old) = self.service_accounts.remove(id) {
            self.service_account_index
                .remove(old.realm_id, old.id, Some(old.client_id));
        }
    }
}
