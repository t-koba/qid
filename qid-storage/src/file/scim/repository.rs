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
        let mut failed = None;
        self.commit_change(|store| {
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
                    rollback_scim_creates(store, &users, &groups);
                    failed = Some(index);
                    return Err(error);
                }
            }
            Ok((
                (),
                Some(move |store: &mut Store, ()| rollback_scim_creates(store, &users, &groups)),
            ))
        })
        .await
        .map_err(|error| ScimCreateError {
            index: failed,
            error,
        })
    }

    async fn create_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.create_scim_batch(&[ScimCreate::User(user)])
            .await
            .map_err(|error| error.error)
    }

    async fn get_scim_user(&self, id: &str) -> QidResult<Option<ScimUser>> {
        Ok(self.map_get(|store| store.scim_users.get(id)).await)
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
        self.create_scim_batch(&[ScimCreate::Group(group)])
            .await
            .map_err(|error| error.error)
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
        self.put_aux(
            &device.id,
            |s| &mut s.scim_devices,
            |existing| {
                reject_duplicate_id(existing.is_some(), crate::domain::conflict::scim_device)?;
                Ok(device.clone())
            },
        )
        .await
    }

    async fn upsert_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        self.put_aux(
            &device.id,
            |s| &mut s.scim_devices,
            |existing| {
                crate::ownership::ensure_same_binding(
                    existing.map(|r| &r.realm_id),
                    &device.realm_id,
                    crate::domain::conflict::scim_device_other_realm,
                )?;
                Ok(device.clone())
            },
        )
        .await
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
        Ok(self
            .delete_scim_device_if(id, realm, Box::new(|_| Ok(())))
            .await?
            == crate::ScimDeleteOutcome::Deleted)
    }

    async fn mutate_scim_device(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimDeviceRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimDeviceRecord>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_devices)
            .await
    }

    async fn create_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        self.put_aux(
            &subscription.id,
            |s| &mut s.scim_event_subscriptions,
            |existing| {
                reject_duplicate_id(
                    existing.is_some(),
                    crate::domain::conflict::scim_event_subscription,
                )?;
                Ok(subscription.clone())
            },
        )
        .await
    }

    async fn upsert_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        self.put_aux(
            &subscription.id,
            |s| &mut s.scim_event_subscriptions,
            |existing| {
                crate::ownership::ensure_same_binding(
                    existing.map(|r| &r.realm_id),
                    &subscription.realm_id,
                    crate::domain::conflict::scim_event_subscription_other_realm,
                )?;
                let mut row = subscription.clone();
                if let Some(old) = existing {
                    row.created_at = old.created_at;
                }
                Ok(row)
            },
        )
        .await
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
        Ok(self
            .delete_scim_event_subscription_if(id, realm, Box::new(|_| Ok(())))
            .await?
            == crate::ScimDeleteOutcome::Deleted)
    }

    async fn mutate_scim_event_subscription(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimEventSubscriptionRecord>>> {
        self.mutate_resource(id, mutation, |store| &mut store.scim_event_subscriptions)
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
        after.validate()?;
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

trait ResourceRows<T> {
    fn row(&self, id: &str) -> Option<&T>;
    fn set(&mut self, id: String, row: Option<T>);
    fn validate(&self, id: &str, current: &T, replacement: &T) -> QidResult<()>;
}

impl<T: IndexedScimRow> ResourceRows<T> for ScimRows<T> {
    fn row(&self, id: &str) -> Option<&T> {
        self.get(id)
    }
    fn set(&mut self, id: String, row: Option<T>) {
        if let Some(row) = row {
            self.insert_record(id, row);
        } else {
            self.remove(&id);
        }
    }
    fn validate(&self, id: &str, current: &T, replacement: &T) -> QidResult<()> {
        crate::domain::ensure_scim_mutation_keeps_identity(
            (current.id(), current.identity().map(|(realm, _)| realm)),
            (
                replacement.id(),
                replacement.identity().map(|(realm, _)| realm),
            ),
        )?;
        if self
            .iter()
            .any(|(key, stored)| key != id && stored.identity() == replacement.identity())
        {
            return Err(QidError::UniqueViolation {
                message: crate::domain::conflict::scim_identity(),
            });
        }
        Ok(())
    }
}
impl<T: AuxScimRow> ResourceRows<T> for AuxScimRows<T> {
    fn row(&self, id: &str) -> Option<&T> {
        self.get(id)
    }
    fn set(&mut self, id: String, row: Option<T>) {
        if let Some(row) = row {
            self.insert_indexed(id, row);
        } else {
            self.remove(&id);
        }
    }
    fn validate(&self, _: &str, current: &T, replacement: &T) -> QidResult<()> {
        current.validate_replacement(replacement)
    }
}
impl FileRepository {
    async fn put_aux<T: AuxScimRow + 'static>(
        &self,
        id: &str,
        table: fn(&mut Store) -> &mut AuxScimRows<T>,
        decide: impl FnOnce(Option<&T>) -> QidResult<T> + Send,
    ) -> QidResult<()> {
        self.commit_change(|store| {
            let rows = table(store);
            let old = rows.get(id);
            let next = decide(old)?;
            let old = old.cloned();
            let id = id.to_owned();
            rows.insert_indexed(id.clone(), next);
            Ok((
                (),
                Some(move |store: &mut Store, ()| table(store).set(id, old)),
            ))
        })
        .await
    }
    async fn mutate_resource<T: Clone + Send + 'static, R: ResourceRows<T> + 'static>(
        &self,
        id: &str,
        mutation: ScimMutator<'_, T>,
        table: fn(&mut Store) -> &mut R,
    ) -> QidResult<Option<ScimMutationResult<T>>> {
        self.commit_change(|store| {
            let rows = table(store);
            let Some(current) = rows.row(id) else {
                return Ok((None, None));
            };
            let next = match mutation(current)? {
                ScimMutation::Reject => return Ok((None, None)),
                ScimMutation::Unchanged => {
                    return Ok((
                        Some(ScimMutationResult {
                            resource: current.clone(),
                            changed: false,
                        }),
                        None,
                    ));
                }
                ScimMutation::Delete => None,
                ScimMutation::Replace(row) => {
                    rows.validate(id, current, &row)?;
                    Some(row)
                }
            };
            let old = current.clone();
            let resource = next.as_ref().unwrap_or(current).clone();
            let id = id.to_owned();
            rows.set(id.clone(), next);
            Ok((
                Some(ScimMutationResult {
                    resource,
                    changed: true,
                }),
                Some(move |store: &mut Store, _| table(store).set(id, Some(old))),
            ))
        })
        .await
    }
}
