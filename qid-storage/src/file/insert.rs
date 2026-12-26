use super::*;

/// Keys for create-only writes and SCIM replacement validation.
pub(super) trait InsertIdentity: Clone {
    const RECORD: &'static str;
    const IDENTITY: &'static str;
    const GLOBAL_IDENTITY: bool = false;
    fn id(&self) -> &str;
    fn identity(&self) -> Option<(&str, &str)>;
}

macro_rules! insert_identity {
    ($type:ty, $record:literal, $identity:literal, $id:ident, |$record_var:ident| $key:expr) => {
        insert_identity!($type, $record, $identity, $id, |$record_var| $key, false);
    };
    ($type:ty, $record:literal, $identity:literal, $id:ident, |$record_var:ident| $key:expr, $global:expr) => {
        impl InsertIdentity for $type {
            const RECORD: &'static str = $record;
            const IDENTITY: &'static str = $identity;
            const GLOBAL_IDENTITY: bool = $global;
            fn id(&self) -> &str {
                &self.$id
            }
            fn identity(&self) -> Option<(&str, &str)> {
                let $record_var = self;
                $key
            }
        }
    };
}

insert_identity!(
    PolicyBundle,
    "policy bundle",
    "policy bundle",
    id,
    |record| Some((&record.realm_id, &record.name))
);
insert_identity!(ScimUser, "SCIM user", "user name", id, |record| Some((
    &record.realm_id,
    &record.user_name
)));
insert_identity!(ScimGroup, "SCIM group", "display name", id, |record| Some(
    (&record.realm_id, &record.display_name)
));
insert_identity!(Client, "client", "client id", id, |record| Some((
    &record.realm_id,
    &record.client_id
)));
pub(super) trait InsertMap<T> {
    fn contains_id(&self, id: &str) -> bool;
    fn has_identity(&self, identity: (&str, &str)) -> bool;
    fn insert_record(&mut self, id: String, record: T);
    fn remove_record(&mut self, id: &str);
}

macro_rules! insert_map {
    ($map:ident) => {
        impl<T: InsertIdentity> InsertMap<T> for $map<String, T> {
            fn contains_id(&self, id: &str) -> bool {
                self.contains_key(id)
            }
            fn has_identity(&self, identity: (&str, &str)) -> bool {
                self.values()
                    .any(|record| record.identity() == Some(identity))
            }
            fn insert_record(&mut self, id: String, record: T) {
                self.insert(id, record);
            }
            fn remove_record(&mut self, id: &str) {
                self.remove(id);
            }
        }
    };
}
insert_map!(HashMap);
insert_map!(BTreeMap);

pub(super) fn validate_new_record<T: InsertIdentity>(
    map: &impl InsertMap<T>,
    record: &T,
) -> QidResult<()> {
    reject_duplicate_id(map.contains_id(record.id()), || {
        format!("{} record ID {} already exists", T::RECORD, record.id())
    })?;
    if let Some(key) = record.identity()
        && map.has_identity(key)
    {
        let (owner, identity) = key;
        let message = if T::GLOBAL_IDENTITY {
            format!("{} {identity} already exists globally", T::IDENTITY)
        } else {
            format!("{} {identity} already exists in realm {owner}", T::IDENTITY)
        };
        return Err(QidError::Conflict { message });
    }
    Ok(())
}

pub(super) fn insert_new_record<T: InsertIdentity>(
    map: &mut impl InsertMap<T>,
    record: &T,
) -> QidResult<()> {
    validate_new_record(map, record)?;
    map.insert_record(record.id().to_owned(), record.clone());
    Ok(())
}

impl FileRepository {
    /// Check both keys and insert under the exclusive store lock, then persist.
    /// An absent identity is not unique, matching SQL's multiple-NULL behavior.
    pub(super) async fn insert_new<T, M>(
        &self,
        record: &T,
        select: fn(&mut Store) -> &mut M,
    ) -> QidResult<()>
    where
        T: InsertIdentity + Send + 'static,
        M: InsertMap<T> + Send + 'static,
    {
        self.insert_new_checked(record, select, |_| Ok(())).await
    }

    /// Run `check` and the create-only insert in one spawned critical section.
    /// Immediate mode persists while holding the save and store locks; a
    /// failed write rolls the record back and restores the prior document
    /// when the failure happened after the rename. Interval mode only marks
    /// the store dirty, matching the other account-store writes.
    pub(super) async fn insert_new_checked<T, M>(
        &self,
        record: &T,
        select: fn(&mut Store) -> &mut M,
        check: impl FnOnce(&Store) -> QidResult<()> + Send + 'static,
    ) -> QidResult<()>
    where
        T: InsertIdentity + Send + 'static,
        M: InsertMap<T> + Send + 'static,
    {
        let repo = self.clone();
        let record = record.clone();
        tokio::spawn(async move {
            let save_guard = match repo.flush_mode {
                FileFlushMode::Immediate => Some(repo.save_lock.lock().await),
                FileFlushMode::Interval(_) => None,
            };
            let mut store = repo.store.write().await;
            check(&store)?;
            let id = record.id().to_owned();
            insert_new_record(select(&mut store), &record)?;
            repo.persist_after_insert(save_guard.as_ref(), &mut store, move |store| {
                select(store).remove_record(&id);
            })
            .await
        })
        .await
        .map_err(|error| QidError::Internal {
            message: format!("record insert task failed: {error}"),
        })?
    }

    /// Persist an insert made under the save and store locks. On failure,
    /// run `rollback` while still holding both locks and restore the prior
    /// document when the failure happened after the rename.
    pub(super) async fn persist_after_insert(
        &self,
        save_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
        store: &mut Store,
        rollback: impl FnOnce(&mut Store),
    ) -> QidResult<()> {
        if let Err(error) = self.persist_account_store(save_guard, store).await {
            rollback(store);
            if let Some(save_guard) = save_guard
                && !self.read_only
            {
                let restore = async {
                    let content = encode_store_document(store)?;
                    self.write_store_content_locked(save_guard, &content).await
                }
                .await;
                if let Err(restore_error) = restore {
                    self.dirty.store(true, Ordering::Release);
                    return Err(QidError::Internal {
                        message: format!(
                            "record persistence failed ({error}); restoring prior store failed ({restore_error})"
                        ),
                    });
                }
            }
            return Err(error);
        }
        Ok(())
    }
}

insert_identity!(
    ParRequest,
    "PAR request",
    "PAR request URI",
    request_uri,
    |_record| None
);
// The user code is globally unique, so every grant shares one scope.
insert_identity!(
    DeviceAuthorizationGrant,
    "device authorization grant",
    "device user code",
    device_code_hash,
    |record| Some(("", &record.user_code)),
    true
);
insert_identity!(
    BackchannelAuthenticationGrant,
    "backchannel authentication grant",
    "backchannel authentication grant",
    auth_req_id_hash,
    |_record| None
);
