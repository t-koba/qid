use super::*;

#[async_trait]
impl ScimRepository for FileRepository {
    async fn get_hr_receipt(
        &self,
        realm_id: &str,
        provider_id: &str,
    ) -> QidResult<Option<crate::HrReceipt>> {
        self.read_hr_receipt(realm_id, provider_id).await
    }
    async fn apply_hr_batch(&self, batch: &crate::HrBatch) -> QidResult<crate::HrBatchResult> {
        self.commit_hr_batch(batch).await
    }

    async fn create_scim_batch(&self, records: &[ScimCreate<'_>]) -> Result<(), ScimCreateError> {
        if records.is_empty() {
            return Ok(());
        }
        let save = if self.flush_mode == FileFlushMode::Immediate {
            Some(self.save_lock.clone().lock_owned().await)
        } else {
            None
        };
        let mut store = self.store.clone().write_owned().await;
        let mut users = Vec::new();
        let mut groups = Vec::new();
        for (index, record) in records.iter().enumerate() {
            let result = match record {
                ScimCreate::User(user) => insert_new_record(&mut store.scim_users, *user)
                    .map(|()| users.push(user.id.clone())),
                ScimCreate::Group(group) => insert_new_record(&mut store.scim_groups, *group)
                    .map(|()| groups.push(group.id.clone())),
            };
            if let Err(error) = result {
                rollback_scim_creates(&mut store, &users, &groups);
                return Err(ScimCreateError {
                    index: Some(index),
                    error,
                });
            }
        }

        // Keep the store lock through persistence or rollback even if the
        // caller is cancelled. Interval mode marks the complete batch dirty;
        // immediate mode writes it while holding the save lock.
        let repo = self.clone();
        tokio::spawn(async move {
            let result = if let Some(save) = save.as_ref() {
                async {
                    #[cfg(test)]
                    repo.before_flush().await?;
                    let content = encode_store_document(&store)?;
                    repo.write_store_content_locked(save, &content).await
                }
                .await
            } else {
                repo.dirty.store(true, Ordering::Release);
                Ok(())
            };
            if let Err(error) = result {
                rollback_scim_creates(&mut store, &users, &groups);
                if let Some(save) = save.as_ref() {
                    let restore = async {
                        let content = encode_store_document(&store)?;
                        repo.write_store_content_locked(save, &content).await
                    }
                    .await;
                    if let Err(restore_error) = restore {
                        repo.dirty.store(true, Ordering::Release);
                        return Err(QidError::Internal {
                            message: format!(
                                "SCIM batch persistence failed ({error}); restoring prior store failed ({restore_error})"
                            ),
                        });
                    }
                }
                return Err(error);
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| {
            Err(QidError::Internal {
                message: "SCIM batch storage task failed".into(),
            })
        })
        .map_err(|error| ScimCreateError { index: None, error })
    }

    async fn create_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.insert_new(user, |store| &mut store.scim_users).await
    }

    async fn get_scim_user(&self, id: &str) -> QidResult<Option<ScimUser>> {
        Ok(self.map_get(|store| store.scim_users.get(id)).await)
    }

    async fn list_scim_users(&self, realm_id: &RealmId) -> QidResult<Vec<ScimUser>> {
        self.list_scim_users_page(realm_id, 0, usize::MAX).await
    }

    async fn list_scim_users_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimUser>> {
        let store = self.store.read().await;
        Ok(store.scim_users.id_page(realm_id.as_str(), offset, limit).1)
    }

    async fn query_scim_users(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimUserFilter>>,
        sort: ScimUserSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)> {
        let store = self.store.read().await;
        let users = &store.scim_users;
        if let Some(ScimListFilter::Atom(ScimUserFilter::Id(id))) = filter {
            return Ok(users.exact_id_page(realm_id.as_str(), id, offset, limit));
        }
        let filter = users.bind_complex_values(realm_id.as_str(), filter, |atom| match atom {
            ScimUserFilter::EmailValue(value) => Some(value),
            _ => None,
        });
        let matches = |u: &&ScimUser| {
            let Some(filter) = &filter else {
                return true;
            };
            let enterprise = |attribute: &crate::ScimEnterpriseAttribute| {
                u.enterprise_json
                    .get(attribute.key())
                    .and_then(serde_json::Value::as_str)
            };
            filter.matches(&|(filter, ids)| match filter {
                ScimUserFilter::EmailValue(_) => ids.is_some_and(|ids| ids.contains(&u.id)),
                ScimUserFilter::UserName(value) => {
                    matches_caseless(Some(&u.user_name), value, true)
                }
                ScimUserFilter::Id(value) => u.id == *value,
                ScimUserFilter::IdNotEqual(value) => differs_exactly(Some(&u.id), value),
                ScimUserFilter::ExternalId(value) => u.external_id.as_ref() == Some(value),
                ScimUserFilter::Active(value) => u.active == *value,
                ScimUserFilter::Enterprise(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, true)
                }
                ScimUserFilter::UserNameNotEqual(value) => {
                    matches_caseless(Some(&u.user_name), value, false)
                }
                ScimUserFilter::ExternalIdNotEqual(value) => {
                    differs_exactly(u.external_id.as_deref(), value)
                }
                ScimUserFilter::ActiveNotEqual(value) => u.active != *value,
                ScimUserFilter::EnterpriseNotEqual(attribute, value) => {
                    matches_caseless(enterprise(attribute), value, false)
                }
                ScimUserFilter::EmailValueSubstring(op, value) => u.complex_substring(*op, value),
                ScimUserFilter::UserNameSubstring(op, value) => {
                    op.matches(Some(&u.user_name), false, value)
                }
                ScimUserFilter::IdSubstring(op, value) => op.matches(Some(&u.id), true, value),
                ScimUserFilter::ExternalIdSubstring(op, value) => {
                    op.matches(u.external_id.as_deref(), true, value)
                }
                ScimUserFilter::EnterpriseSubstring(attribute, op, value) => {
                    op.matches(enterprise(attribute), false, value)
                }
                ScimUserFilter::Present(attribute) => match attribute {
                    ScimUserAttribute::Id => !u.id.is_empty(),
                    ScimUserAttribute::EmailValue => u.complex_present(),
                    ScimUserAttribute::UserName => !u.user_name.is_empty(),
                    ScimUserAttribute::ExternalId => {
                        u.external_id.as_ref().is_some_and(|id| !id.is_empty())
                    }
                    ScimUserAttribute::Active => true,
                    ScimUserAttribute::Enterprise(attribute) => {
                        enterprise(attribute).is_some_and(|value| !value.is_empty())
                    }
                },
                ScimUserFilter::Custom {
                    schema,
                    attribute,
                    multi_valued,
                    predicate,
                } => u
                    .custom_attributes
                    .get(schema)
                    .and_then(|attrs| attrs.get(attribute))
                    .is_some_and(|stored| predicate.matches(stored, *multi_valued)),
            })
        };
        let (field, descending) = match sort {
            ScimUserSort::Id | ScimUserSort::IdDescending => {
                let descending = matches!(sort, ScimUserSort::IdDescending);
                let ids = match &filter {
                    None => users.by_realm_ids.get(realm_id.as_str()),
                    Some(ScimListFilter::Atom((ScimUserFilter::EmailValue(_), ids))) => *ids,
                    Some(_) => {
                        let rows = users.realm_rows(realm_id.as_str(), descending);
                        return Ok(filtered_page(rows.filter(matches), offset, limit));
                    }
                };
                return Ok(users.posting_page(ids, descending, offset, limit));
            }
            ScimUserSort::UserNameAscending => (IndexField::Name, false),
            ScimUserSort::UserNameDescending => (IndexField::Name, true),
            ScimUserSort::ExternalId { descending } => (IndexField::ExternalId, descending),
        };
        Ok(filtered_page(
            users
                .sorted(realm_id.as_str(), field, descending)
                .filter(matches),
            offset,
            limit,
        ))
    }

    async fn count_scim_users(&self, realm_id: &RealmId) -> QidResult<usize> {
        Ok(self.store.read().await.scim_users.realm_count(&realm_id.0))
    }

    async fn mutate_scim_user(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimUser>,
    ) -> QidResult<Option<ScimMutationResult<ScimUser>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_users)
            .await
    }

    async fn create_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        self.insert_new(group, |store| &mut store.scim_groups).await
    }

    async fn list_scim_groups(&self, realm_id: &RealmId) -> QidResult<Vec<ScimGroup>> {
        self.list_scim_groups_page(realm_id, 0, usize::MAX).await
    }

    async fn list_scim_groups_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ScimGroup>> {
        let store = self.store.read().await;
        Ok(store
            .scim_groups
            .id_page(realm_id.as_str(), offset, limit)
            .1)
    }

    async fn query_scim_groups(
        &self,
        realm_id: &RealmId,
        filters: Option<&ScimListFilter<ScimGroupFilter>>,
        sort: ScimGroupSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)> {
        let store = self.store.read().await;
        let groups = &store.scim_groups;
        if let Some(ScimListFilter::Atom(ScimGroupFilter::Id(id))) = filters {
            return Ok(groups.exact_id_page(realm_id.as_str(), id, offset, limit));
        }
        let filters = groups.bind_complex_values(realm_id.as_str(), filters, |atom| match atom {
            ScimGroupFilter::MemberValue(value) => Some(value),
            _ => None,
        });
        let matches = |g: &&ScimGroup| {
            let Some(filter) = &filters else {
                return true;
            };
            filter.matches(&|(filter, member_ids)| match filter {
                ScimGroupFilter::MemberValue(_) => {
                    member_ids.is_some_and(|ids| ids.contains(&g.id))
                }
                ScimGroupFilter::DisplayName(value) => {
                    matches_caseless(Some(&g.display_name), value, true)
                }
                ScimGroupFilter::Id(value) => g.id == *value,
                ScimGroupFilter::IdNotEqual(value) => differs_exactly(Some(&g.id), value),
                ScimGroupFilter::ExternalId(value) => g.external_id.as_ref() == Some(value),
                ScimGroupFilter::DisplayNameNotEqual(value) => {
                    matches_caseless(Some(&g.display_name), value, false)
                }
                ScimGroupFilter::ExternalIdNotEqual(value) => {
                    differs_exactly(g.external_id.as_deref(), value)
                }
                ScimGroupFilter::Substring(attribute, op, value) => match attribute {
                    ScimGroupAttribute::Id => op.matches(Some(&g.id), true, value),
                    ScimGroupAttribute::MemberValue => g.complex_substring(*op, value),
                    ScimGroupAttribute::DisplayName => {
                        op.matches(Some(&g.display_name), false, value)
                    }
                    ScimGroupAttribute::ExternalId => {
                        op.matches(g.external_id.as_deref(), true, value)
                    }
                },
                ScimGroupFilter::Present(ScimGroupAttribute::Id) => !g.id.is_empty(),
                ScimGroupFilter::Present(ScimGroupAttribute::MemberValue) => g.complex_present(),
                ScimGroupFilter::Present(ScimGroupAttribute::DisplayName) => {
                    !g.display_name.is_empty()
                }
                ScimGroupFilter::Present(ScimGroupAttribute::ExternalId) => {
                    g.external_id.as_ref().is_some_and(|id| !id.is_empty())
                }
            })
        };
        let (field, descending) = match sort {
            ScimGroupSort::Id | ScimGroupSort::IdDescending => {
                let descending = matches!(sort, ScimGroupSort::IdDescending);
                let ids = match &filters {
                    None => groups.by_realm_ids.get(realm_id.as_str()),
                    Some(ScimListFilter::Atom((ScimGroupFilter::MemberValue(_), ids))) => *ids,
                    Some(_) => {
                        let rows = groups.realm_rows(realm_id.as_str(), descending);
                        return Ok(filtered_page(rows.filter(matches), offset, limit));
                    }
                };
                return Ok(groups.posting_page(ids, descending, offset, limit));
            }
            ScimGroupSort::DisplayName { descending } => (IndexField::Name, descending),
            ScimGroupSort::ExternalId { descending } => (IndexField::ExternalId, descending),
        };
        Ok(filtered_page(
            groups
                .sorted(realm_id.as_str(), field, descending)
                .filter(matches),
            offset,
            limit,
        ))
    }

    async fn count_scim_groups(&self, realm_id: &RealmId) -> QidResult<usize> {
        Ok(self.store.read().await.scim_groups.realm_count(&realm_id.0))
    }

    async fn get_scim_group(&self, id: &str) -> QidResult<Option<ScimGroup>> {
        Ok(self.map_get(|store| store.scim_groups.get(id)).await)
    }

    async fn mutate_scim_group(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimGroup>,
    ) -> QidResult<Option<ScimMutationResult<ScimGroup>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_groups)
            .await
    }

    async fn create_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        let mut store = self.store.write().await;
        if store.scim_devices.contains_key(&device.id) {
            return Err(QidError::Conflict {
                message: "SCIM device ID already exists".to_string(),
            });
        }
        store
            .scim_devices
            .insert_indexed(device.id.clone(), device.clone());
        drop(store);
        self.save().await
    }

    async fn upsert_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        let mut store = self.store.write().await;
        crate::ownership::ensure_same_binding(
            store
                .scim_devices
                .get(&device.id)
                .map(|existing| &existing.realm_id),
            &device.realm_id,
            || "SCIM device ID belongs to another realm".to_string(),
        )?;
        store
            .scim_devices
            .insert_indexed(device.id.clone(), device.clone());
        drop(store);
        self.save().await
    }

    async fn get_scim_device(&self, id: &str) -> QidResult<Option<ScimDeviceRecord>> {
        Ok(self.map_get(|store| store.scim_devices.get(id)).await)
    }

    async fn list_scim_devices_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimDeviceRecord>)> {
        let store = self.store.read().await;
        Ok(store.scim_devices.page(realm_id.as_str(), offset, limit))
    }

    async fn delete_scim_device(&self, id: &str, realm: Option<&str>) -> QidResult<bool> {
        let mut store = self.store.write().await;
        let in_scope =
            realm.is_none_or(|r| store.scim_devices.get(id).is_some_and(|d| d.realm_id == r));
        let removed = in_scope && store.scim_devices.remove(id).is_some();
        drop(store);
        if removed {
            self.save().await?;
        }
        Ok(removed)
    }

    async fn mutate_scim_device(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimDeviceRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimDeviceRecord>>> {
        self.mutate_aux_resource(id, mutation, |store| &mut store.scim_devices)
            .await
    }

    async fn create_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        if store
            .scim_event_subscriptions
            .contains_key(&subscription.id)
        {
            return Err(QidError::Conflict {
                message: "SCIM event subscription ID already exists".to_string(),
            });
        }
        store
            .scim_event_subscriptions
            .insert_indexed(subscription.id.clone(), subscription.clone());
        drop(store);
        self.save().await
    }

    async fn upsert_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let mut subscription = subscription.clone();
        let existing = store.scim_event_subscriptions.get(&subscription.id);
        crate::ownership::ensure_same_binding(
            existing.map(|existing| &existing.realm_id),
            &subscription.realm_id,
            || "SCIM event subscription ID belongs to another realm".to_string(),
        )?;
        subscription.created_at = existing.map_or(subscription.created_at, |s| s.created_at);
        store
            .scim_event_subscriptions
            .insert_indexed(subscription.id.clone(), subscription);
        drop(store);
        self.save().await
    }

    async fn get_scim_event_subscription(
        &self,
        id: &str,
    ) -> QidResult<Option<ScimEventSubscriptionRecord>> {
        let store = self.store.read().await;
        Ok(store.scim_event_subscriptions.get(id).cloned())
    }

    async fn list_scim_event_subscriptions_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimEventSubscriptionRecord>)> {
        let store = self.store.read().await;
        Ok(store
            .scim_event_subscriptions
            .page(realm_id.as_str(), offset, limit))
    }

    async fn delete_scim_event_subscription(
        &self,
        id: &str,
        realm: Option<&str>,
    ) -> QidResult<bool> {
        let mut store = self.store.write().await;
        let existing = store.scim_event_subscriptions.get(id);
        let in_scope = realm.is_none_or(|r| existing.is_some_and(|d| d.realm_id == r));
        let removed = in_scope && store.scim_event_subscriptions.remove(id).is_some();
        drop(store);
        if removed {
            self.save().await?;
        }
        Ok(removed)
    }

    async fn mutate_scim_event_subscription(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimEventSubscriptionRecord>>> {
        self.mutate_aux_resource(id, mutation, |store| &mut store.scim_event_subscriptions)
            .await
    }

    async fn query_scim_resources_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        let store = self.store.read().await;
        Ok(global_resource_page(
            &store,
            realm_id.as_str(),
            sort,
            filter,
            offset,
            None,
            limit,
        ))
    }

    async fn query_scim_resources_page_after(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        after: &ScimResourceCursor,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        if after.type_rank > 3 {
            return Err(QidError::BadRequest {
                message: "invalid cross-resource cursor key".into(),
            });
        }
        let store = self.store.read().await;
        Ok(global_resource_page(
            &store,
            realm_id.as_str(),
            sort,
            filter,
            0,
            Some(after),
            limit,
        ))
    }
}

fn global_resource_page(
    store: &super::Store,
    realm: &str,
    sort: ScimResourceSort,
    filter: Option<&ScimResourceFilter>,
    offset: usize,
    after: Option<&ScimResourceCursor>,
    limit: usize,
) -> (usize, Vec<ScimResource>) {
    let ids = if let Some(lookup) = filter.and_then(ScimResourceFilter::external_lookup) {
        std::array::from_fn(|rank| match rank {
            _ if !lookup.includes(rank as u8) => None,
            0 => store.scim_users.exact_external_id_ids(realm, lookup.value),
            1 => store.scim_groups.exact_external_id_ids(realm, lookup.value),
            2 => store
                .scim_devices
                .exact_external_id_ids(realm, lookup.value),
            _ => None,
        })
    } else if let Some(ScimResourceFilter::ResourceType(target)) = filter {
        resource_type_selection(store, realm, target).unwrap_or_default()
    } else {
        [
            store.scim_users.by_realm_ids.get(realm),
            store.scim_groups.by_realm_ids.get(realm),
            store.scim_devices.by_realm.get(realm),
            store.scim_event_subscriptions.by_realm.get(realm),
        ]
    };
    if let Some(lookup) = filter.and_then(ScimResourceFilter::id_lookup) {
        // At most one hit per type; equal IDs always sort by ascending rank.
        let hits = [0u8, 1, 2, 3].map(|rank| {
            (lookup.includes(rank) && ids[usize::from(rank)]?.contains(lookup.value))
                .then_some(rank)
        });
        let ranks = hits.into_iter().flatten();
        let total = ranks.clone().count();
        let page = ranks
            .filter(|&rank| sort.follows(rank, lookup.value, after))
            .skip(offset)
            .take(limit)
            .filter_map(|rank| resource_from_key(store, rank, lookup.value))
            .collect();
        return (total, page);
    }
    if sort == ScimResourceSort::TypeThenId && after.is_none() {
        let counts = ids.map(|set| set.map_or(0, BTreeSet::len));
        let mut page = Vec::new();
        for (rank, window) in scim_type_windows(counts, offset, limit)
            .into_iter()
            .enumerate()
        {
            if window.is_empty() {
                continue;
            }
            page.extend(
                ids[rank]
                    .into_iter()
                    .flatten()
                    .skip(window.start)
                    .take(window.len())
                    .filter_map(|id| resource_from_key(store, rank as u8, id)),
            );
        }
        return (counts.into_iter().fold(0, usize::saturating_add), page);
    }
    indexed_resource_page(store, ids, sort, offset, after, limit)
}

impl FileRepository {
    async fn mutate_aux_resource<T: AuxScimRow>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut AuxScimRows<T>,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let Some(current) = resources(&mut store).get(id).cloned() else {
            return Ok(None);
        };
        let resource = match mutation(&current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => {
                return Ok(Some(ScimMutationResult {
                    resource: current,
                    changed: false,
                }));
            }
            ScimMutation::Replace(replacement) => {
                current.validate_replacement(&replacement)?;
                resources(&mut store).insert_indexed(id.to_owned(), replacement.clone());
                replacement
            }
            ScimMutation::Delete => {
                resources(&mut store)
                    .remove(id)
                    .ok_or_else(|| QidError::Internal {
                        message: "SCIM row disappeared".into(),
                    })?
            }
        };
        drop(store);
        self.save().await?;
        Ok(Some(ScimMutationResult {
            resource,
            changed: true,
        }))
    }

    /// Apply the callback under the exclusive store lock and flush applied writes.
    async fn mutate_resource<T: IndexedScimRow>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        resources: fn(&mut Store) -> &mut ScimRows<T>,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        let mut store = self.store.write().await;
        let resources = resources(&mut store);
        let Some(current) = resources.get(id) else {
            return Ok(None);
        };
        let resource = match mutation(current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => {
                return Ok(Some(ScimMutationResult {
                    resource: current.clone(),
                    changed: false,
                }));
            }
            ScimMutation::Replace(replacement) => {
                if current.id() != replacement.id()
                    || current.identity().map(|(realm, _)| realm)
                        != replacement.identity().map(|(realm, _)| realm)
                {
                    return Err(QidError::BadRequest {
                        message: "serialized mutation cannot change resource identity".into(),
                    });
                }
                if resources
                    .iter()
                    .any(|(key, stored)| key != id && stored.identity() == replacement.identity())
                {
                    return Err(QidError::UniqueViolation {
                        message: crate::domain::conflict::scim_identity(),
                    });
                }
                resources.insert_record(id.to_string(), replacement.clone());
                replacement
            }
            ScimMutation::Delete => resources.remove(id).ok_or_else(|| QidError::Internal {
                message: "SCIM row disappeared".into(),
            })?,
        };
        drop(store);
        self.save().await?;
        Ok(Some(ScimMutationResult {
            resource,
            changed: true,
        }))
    }
}
