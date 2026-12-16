use super::*;
use std::ops::Bound::{Excluded, Unbounded};

type Key = (String, String);

/// Derived under the store lock. Keep every matching store key so legacy
/// duplicates remain detectable until the ambiguity is resolved.
#[derive(Debug, Clone, Default)]
pub(super) struct IdentityIndex {
    ids: BTreeSet<Key>,
    aliases: BTreeMap<Key, Vec<String>>,
}

impl IdentityIndex {
    fn insert(&mut self, owner: &str, realm: &str, id: &str, alias: Option<&str>) {
        if !id.trim().is_empty() {
            self.ids.insert((realm.into(), id.into()));
        }
        if let Some(value) = alias {
            self.aliases
                .entry((realm.into(), value.into()))
                .or_default()
                .push(owner.into());
        }
    }

    fn remove(&mut self, owner: &str, realm: String, id: String, alias: Option<String>) {
        self.ids.remove(&(realm.clone(), id));
        if let Some(value) = alias {
            let key = (realm, value);
            if let Some(owners) = self.aliases.get_mut(&key) {
                owners.retain(|key| key != owner);
                if owners.is_empty() {
                    self.aliases.remove(&key);
                }
            }
        }
    }

    pub(super) fn owners(&self, realm: &str, alias: &str) -> impl Iterator<Item = &String> {
        self.aliases
            .get(&(realm.into(), alias.into()))
            .into_iter()
            .flatten()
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
    pub(super) fn rebuild_identity_indexes(&mut self) {
        self.user_index = IdentityIndex::default();
        for (key, user) in &self.users {
            self.user_index
                .insert(key, &user.realm_id, &user.id, user.email.as_deref());
        }
        self.rebuild_service_account_index();
    }

    pub(super) fn rebuild_service_account_index(&mut self) {
        self.service_account_index = IdentityIndex::default();
        for (key, sa) in &self.service_accounts {
            self.service_account_index
                .insert(key, &sa.realm_id, &sa.id, Some(&sa.client_id));
        }
    }

    pub(super) fn put_user(&mut self, user: User) {
        self.remove_user(&user.id);
        self.user_index
            .insert(&user.id, &user.realm_id, &user.id, user.email.as_deref());
        self.users.insert(user.id.clone(), user);
    }

    pub(super) fn remove_user(&mut self, id: &str) {
        if let Some(old) = self.users.remove(id) {
            self.user_index.remove(id, old.realm_id, old.id, old.email);
        }
    }

    pub(super) fn put_service_account(&mut self, sa: ServiceAccount) {
        self.remove_service_account(&sa.id);
        self.service_account_index
            .insert(&sa.id, &sa.realm_id, &sa.id, Some(&sa.client_id));
        self.service_accounts.insert(sa.id.clone(), sa);
    }

    pub(super) fn remove_service_account(&mut self, id: &str) {
        if let Some(old) = self.service_accounts.remove(id) {
            self.service_account_index
                .remove(id, old.realm_id, old.id, Some(old.client_id));
        }
    }
}
