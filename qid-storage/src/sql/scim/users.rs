use super::*;

impl SqlRepository {
    pub(crate) async fn backfill_scim_projections(&self) -> Result<(), MigrateError> {
        // Each partial index contains only pending rows. Commit between batches
        // so restarts resume without scanning completed rows or holding all users.
        for projection in [
            CustomProjection::Equality,
            CustomProjection::NumericBounds,
            CustomProjection::SubstringKeys,
        ] {
            while self.backfill_scim_projection_batch(projection).await? != 0 {}
        }
        while self.backfill_user_string_keys_batch().await? != 0 {}
        while self.backfill_group_string_keys_batch().await? != 0 {}
        while self.backfill_user_sort_keys_batch().await? != 0 {}
        while self.backfill_user_external_id_sort_keys_batch().await? != 0 {}
        while self.backfill_group_sort_keys_batch().await? != 0 {}
        while self.backfill_group_external_id_sort_keys_batch().await? != 0 {}
        for index in [ComplexValueIndex::MEMBERS, ComplexValueIndex::EMAILS] {
            while self.backfill_complex_values_batch(&index).await? != 0 {}
        }
        Ok(())
    }

    pub(super) async fn backfill_scim_projection_batch(
        &self,
        projection: CustomProjection,
    ) -> Result<usize, MigrateError> {
        let column = projection.column();
        let (mut tx, pending): (_, Vec<(String, String)>) = self
            .scim_backfill_batch(&format!(
                "SELECT id, custom_attributes_json FROM scim_users WHERE {column} IS NULL AND custom_attributes_json <> '{{}}'"
            ))
            .await?;
        let count = pending.len();
        let update = format!("UPDATE scim_users SET {column} = $1 WHERE id = $2");
        for (id, json) in pending {
            let attrs = serde_json::from_str(&json)
                .map_err(|error| MigrateError::Source(Box::new(error)))?;
            sqlx::query(AssertSqlSafe(update.as_str()))
                .bind(projection.encode(&attrs))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    async fn scim_backfill_batch<T>(
        &self,
        select_pending: &str,
    ) -> Result<(sqlx::Transaction<'_, sqlx::Any>, Vec<T>), MigrateError>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::any::AnyRow> + Send + Unpin,
    {
        let (mut tx, lock) = self.scim_backfill_transaction().await?;
        let pending = sqlx::query_as(AssertSqlSafe(format!(
            "{select_pending} ORDER BY id LIMIT {SCIM_BACKFILL_BATCH_SIZE}{lock}"
        )))
        .fetch_all(&mut *tx)
        .await?;
        Ok((tx, pending))
    }

    async fn scim_backfill_transaction(
        &self,
    ) -> Result<(sqlx::Transaction<'_, sqlx::Any>, &'static str), MigrateError> {
        let (begin, lock) = match self.database_kind {
            SqlDatabaseKind::Sqlite => ("BEGIN IMMEDIATE", ""),
            SqlDatabaseKind::Postgres => ("BEGIN", " FOR UPDATE"),
        };
        Ok((self.pool.begin_with(begin).await?, lock))
    }

    pub(super) async fn backfill_user_string_keys_batch(&self) -> Result<usize, MigrateError> {
        let (mut tx, pending): (_, Vec<(String, String, String)>) = self
            .scim_backfill_batch("SELECT id, user_name, enterprise_json FROM scim_users WHERE user_name_filter_key IS NULL")
            .await?;
        let count = pending.len();
        for (id, user_name, enterprise) in pending {
            // As on the normal read path, invalid legacy JSON supplies no Enterprise strings.
            let enterprise = serde_json::from_str(&enterprise).unwrap_or_default();
            bind_scim_user_name_and_enterprise_keys(sqlx::query("UPDATE scim_users SET user_name_filter_key = $1, department_filter_key = $2, employee_number_filter_key = $3, cost_center_filter_key = $4, organization_filter_key = $5, division_filter_key = $6, user_name_sort_key = $7 WHERE id = $8"), &user_name, &enterprise)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    async fn backfill_group_string_keys_batch(&self) -> Result<usize, MigrateError> {
        let (mut tx, pending): (_, Vec<(String, String)>) = self
            .scim_backfill_batch(
                "SELECT id, display_name FROM scim_groups WHERE display_name_filter_key IS NULL",
            )
            .await?;
        let count = pending.len();
        for (id, display_name) in pending {
            sqlx::query("UPDATE scim_groups SET display_name_filter_key = $1 WHERE id = $2")
                .bind(caseless_equality_key(&display_name))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    async fn backfill_user_sort_keys_batch(&self) -> Result<usize, MigrateError> {
        let (mut tx, pending): (_, Vec<(String, String)>) = self
            .scim_backfill_batch(
                "SELECT id, user_name FROM scim_users WHERE user_name_sort_key IS NULL",
            )
            .await?;
        let count = pending.len();
        for (id, user_name) in pending {
            sqlx::query("UPDATE scim_users SET user_name_sort_key = $1 WHERE id = $2")
                .bind(caseless_sort_key(&user_name))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    async fn backfill_user_external_id_sort_keys_batch(&self) -> Result<usize, MigrateError> {
        let (mut tx, pending): (_, Vec<(String, String)>) = self
            .scim_backfill_batch(
                "SELECT id, external_id FROM scim_users WHERE external_id IS NOT NULL AND external_id_sort_key IS NULL",
            )
            .await?;
        let count = pending.len();
        for (id, external_id) in pending {
            sqlx::query("UPDATE scim_users SET external_id_sort_key = $1 WHERE id = $2")
                .bind(external_id.as_bytes())
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    pub(super) async fn backfill_group_sort_keys_batch(&self) -> Result<usize, MigrateError> {
        let (mut tx, pending): (_, Vec<(String, String)>) = self
            .scim_backfill_batch(
                "SELECT id, display_name FROM scim_groups WHERE display_name_sort_key IS NULL",
            )
            .await?;
        let count = pending.len();
        for (id, display_name) in pending {
            sqlx::query("UPDATE scim_groups SET display_name_sort_key = $1 WHERE id = $2")
                .bind(caseless_sort_key(&display_name))
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    pub(super) async fn backfill_group_external_id_sort_keys_batch(
        &self,
    ) -> Result<usize, MigrateError> {
        let (mut tx, lock) = self.scim_backfill_transaction().await?;
        // The one-time cursor serializes migrators and bounds each batch to a
        // primary-key range, even when most groups have no external ID.
        let cursor: Option<Option<String>> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT last_id FROM scim_group_external_id_sort_backfill{lock}"
        )))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(cursor) = cursor else {
            tx.commit().await?;
            return Ok(0);
        };
        let after = if cursor.is_some() {
            "WHERE id > $1"
        } else {
            ""
        };
        let query = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT id, external_id FROM scim_groups {after} ORDER BY id LIMIT {SCIM_BACKFILL_BATCH_SIZE}{lock}"
        )));
        let query = if let Some(cursor) = cursor {
            query.bind(cursor)
        } else {
            query
        };
        let pending: Vec<(String, Option<String>)> = query.fetch_all(&mut *tx).await?;
        for (id, external_id) in &pending {
            if let Some(external_id) = external_id {
                sqlx::query("UPDATE scim_groups SET external_id_sort_key = $1 WHERE id = $2")
                    .bind(external_id.as_bytes())
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        if let Some((id, _)) = pending.last() {
            sqlx::query("UPDATE scim_group_external_id_sort_backfill SET last_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("DELETE FROM scim_group_external_id_sort_backfill")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(pending.len())
    }

    pub(super) async fn backfill_complex_values_batch(
        &self,
        index: &ComplexValueIndex,
    ) -> Result<usize, MigrateError> {
        let ComplexValueIndex {
            resource,
            json,
            indexed,
            ..
        } = index;
        let (mut tx, pending): (_, Vec<(String, String, String)>) = self
            .scim_backfill_batch(&format!(
                "SELECT id, realm_id, {json} FROM {resource} WHERE {indexed} IS NULL"
            ))
            .await?;
        let count = pending.len();
        for (id, realm_id, json) in pending {
            // Match the row decoder's handling of legacy malformed JSON.
            let values = serde_json::from_str(&json).unwrap_or_default();
            index.insert(&mut tx, &id, &realm_id, &values).await?;
            index.mark_indexed(&mut tx, &id, &realm_id).await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    fn resource_order(&self, sort: ScimResourceSort) -> String {
        let id = self.scim_id_order(sort == ScimResourceSort::IdDescending);
        if sort == ScimResourceSort::TypeThenId {
            format!("resource_type_rank ASC, {id}")
        } else {
            format!("{id}, resource_type_rank ASC")
        }
    }

    pub(super) fn scim_id_order(&self, descending: bool) -> String {
        let direction = if descending { "DESC" } else { "ASC" };
        format!("id COLLATE {} {direction}", self.id_collation())
    }

    pub(super) fn scim_string_order(
        &self,
        column: &str,
        descending: bool,
        nullable: bool,
    ) -> String {
        let direction = match (descending, nullable) {
            (false, false) => "ASC",
            (false, true) => "ASC NULLS LAST",
            (true, false) => "DESC",
            (true, true) => "DESC NULLS FIRST",
        };
        let prefix = format!("substr({column}, 1, 128)");
        // SQLite substr on an empty blob returns NULL. Use the empty key
        // itself in that case so only an unassigned external ID sorts as NULL.
        let prefix = if nullable {
            format!("COALESCE({prefix}, {column})")
        } else {
            prefix
        };
        format!(
            "{prefix} {direction}, {column} {direction}, {}",
            self.scim_id_order(false)
        )
    }

    pub(super) async fn scim_page<Row, T>(
        &self,
        (source, order): (&str, &str),
        filter: Option<(String, FilterArguments)>,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<T>)>
    where
        Row: for<'r> sqlx::FromRow<'r, sqlx::any::AnyRow> + Send + Unpin + Into<T>,
    {
        // The source and predicates come only from backend constants and typed
        // fields. All request values are bound separately.
        let mut scope = format!("FROM {source} WHERE realm_id = $1");
        let args = if let Some((predicate, args)) = filter {
            scope.push_str(" AND ");
            scope.push_str(&predicate);
            args
        } else {
            FilterArguments::default()
        };
        // Both queries must see the same snapshot, as when paging one list in memory.
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let (total,): (i64,) = sqlx::query_as_with(
            AssertSqlSafe(format!("SELECT COUNT(*) {scope}")),
            args.bind(realm)?,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let total = total.max(0) as usize;
        let page = if limit == 0 || offset >= total {
            Vec::new()
        } else {
            let rows: Vec<Row> = sqlx::query_as_with(
                AssertSqlSafe(format!(
                    "SELECT * {scope} ORDER BY {order} LIMIT ${} OFFSET ${}",
                    args.0.len() + 2,
                    args.0.len() + 3,
                )),
                args.bind(realm)?,
            )
            .bind(page_bound(limit))
            .bind(page_bound(offset))
            .fetch_all(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
            rows.into_iter().map(Into::into).collect()
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }

    fn scim_resource_type_table(resource_type: &str) -> Option<(&'static str, u8)> {
        let rank = ScimResourceFilter::resource_type_rank_for(resource_type)?;
        RESOURCE_SOURCES.get(usize::from(rank)).copied()
    }

    pub(super) async fn scim_root_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        filter: Option<&ScimResourceFilter>,
        offset: usize,
        after: Option<&ScimResourceCursor>,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        if let Some(external_id) = filter.and_then(ScimResourceFilter::external_lookup) {
            return self
                .query_scim_external_id_page(realm_id, sort, external_id, offset, after, limit)
                .await;
        }
        if let Some(ScimResourceFilter::ResourceType(resource_type)) = filter {
            return self
                .query_scim_resource_type_page(realm_id, sort, resource_type, offset, after, limit)
                .await;
        }
        if let Some(id) = filter.and_then(ScimResourceFilter::id_lookup) {
            return self
                .query_scim_id_page(realm_id, sort, id, offset, after, limit)
                .await;
        }
        // Count and bounded page reads share one snapshot.
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let realm = realm_id.as_str();
        let (total, counts) = scim_resource_counts(&mut tx, realm).await?;
        let page = if limit == 0 || offset >= total {
            Vec::new()
        } else if sort == ScimResourceSort::TypeThenId {
            #[cfg(test)]
            scim_page_after_count_gate().await;
            // Counts include rows before the cursor. Apply the limit only as
            // rows arrive, so a short seek can spill into the next type.
            let mut page = Vec::new();
            for (source, window) in
                RESOURCE_SOURCES
                    .into_iter()
                    .zip(scim_type_windows(counts, offset, usize::MAX))
            {
                if page.len() == limit {
                    break;
                }
                if window.is_empty() {
                    continue;
                }
                let take = window.len().min(limit - page.len());
                page.extend(
                    self.scim_type_rows(&mut tx, realm, source, sort, after, (window.start, take))
                        .await?,
                );
            }
            page
        } else {
            // Global ID order needs keys from all types before loading rows.
            let order_by = self.resource_order(sort);
            let mut selects = Vec::with_capacity(RESOURCE_SOURCES.len());
            for (table, rank) in RESOURCE_SOURCES {
                if let Some(condition) =
                    resource_condition(sort, rank, after, self.id_collation(), 2)
                {
                    selects.push(format!("SELECT id, CAST({rank} AS BIGINT) AS resource_type_rank FROM {table} WHERE realm_id = $1{condition}"));
                }
            }
            let bounds = if after.is_some() {
                "LIMIT $3"
            } else {
                "LIMIT $2 OFFSET $3"
            };
            let query = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT id, resource_type_rank FROM ({}) AS resources ORDER BY {order_by} {bounds}",
                selects.join(" UNION ALL "),
            )))
            .bind(realm);
            let query = match after {
                Some(cursor) => query.bind(&cursor.id).bind(page_bound(limit)),
                None => query.bind(page_bound(limit)).bind(page_bound(offset)),
            };
            let keys = query
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
            scim_resources_for_keys(&mut tx, realm, keys).await?
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }

    async fn scim_type_rows(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        realm: &str,
        (table, rank): (&str, u8),
        sort: ScimResourceSort,
        after: Option<&ScimResourceCursor>,
        (offset, limit): (usize, usize),
    ) -> QidResult<Vec<ScimResource>> {
        let Some(condition) = resource_condition(sort, rank, after, self.id_collation(), 2) else {
            return Ok(Vec::new());
        };
        let order_by = self.scim_id_order(sort == ScimResourceSort::IdDescending);
        // A lower-rank TypeThenId cursor has no anchor, so LIMIT still uses $2.
        let anchor = after.filter(|_| !condition.is_empty());
        let limit_param = if anchor.is_some() { 3 } else { 2 };
        let offset_clause = if after.is_none() { " OFFSET $3" } else { "" };
        let mut query = sqlx::query(AssertSqlSafe(format!(
            "SELECT * FROM {table} WHERE realm_id = $1{condition} ORDER BY {order_by} LIMIT ${limit_param}{offset_clause}"
        )))
        .bind(realm);
        if let Some(cursor) = anchor {
            query = query.bind(&cursor.id);
        }
        query = query.bind(page_bound(limit));
        if after.is_none() {
            query = query.bind(page_bound(offset));
        }
        query
            .try_map(|row| decode_resource(row, rank))
            .fetch_all(&mut **tx)
            .await
            .map_err(storage_to_qid_error)
    }

    async fn query_scim_resource_type_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        resource_type: &str,
        offset: usize,
        after: Option<&ScimResourceCursor>,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        let Some(source @ (table, _)) = Self::scim_resource_type_table(resource_type) else {
            return Ok((0, Vec::new()));
        };
        // Count and bounded rows share one read snapshot.
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let realm = realm_id.as_str();
        let (total,): (i64,) = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE realm_id = $1"
        )))
        .bind(realm)
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let total = total.max(0) as usize;
        let page = if limit == 0 || offset >= total {
            Vec::new()
        } else {
            self.scim_type_rows(&mut tx, realm, source, sort, after, (offset, limit))
                .await?
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }

    async fn query_scim_id_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        lookup: ScimLookup<'_>,
        offset: usize,
        after: Option<&ScimResourceCursor>,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        let id = lookup.value;
        // One primary-key hit at most per type. All sorts break equal IDs by
        // ascending rank, so these ranks give both the total and the page keys.
        let mut args = FilterArguments::default();
        let predicate = self.scim_exact_predicate("id", id, true, &mut args);
        let selects: Vec<_> = RESOURCE_SOURCES
            .into_iter()
            .filter(|&(_, rank)| lookup.includes(rank))
            .map(|(table, rank)| {
                format!("SELECT {rank} FROM {table} WHERE realm_id = $1 AND {predicate}")
            })
            .collect();
        if selects.is_empty() {
            return Ok((0, Vec::new()));
        }
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let ranks: Vec<i64> = sqlx::query_scalar_with(
            AssertSqlSafe(format!("{} ORDER BY 1", selects.join(" UNION ALL "))),
            args.bind(realm_id)?,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let total = ranks.len();
        let keys = ranks
            .into_iter()
            .filter(|&rank| sort.follows(rank as u8, id, after))
            .skip(offset)
            .take(limit)
            .map(|rank| (id.to_owned(), rank))
            .collect();
        let page = scim_resources_for_keys(&mut tx, realm_id.as_str(), keys).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }

    async fn query_scim_external_id_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        lookup: ScimLookup<'_>,
        offset: usize,
        after: Option<&ScimResourceCursor>,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
        let external_id = lookup.value;
        let sources: Vec<_> = RESOURCE_SOURCES
            .into_iter()
            .filter(|&(_, rank)| rank != 3 && lookup.includes(rank))
            .collect();
        if sources.is_empty() {
            return Ok((0, Vec::new()));
        }
        // PostgreSQL text cannot contain NUL, matching the existing per-type
        // externalId equality predicate's no-match behavior for this value.
        if self.database_kind == SqlDatabaseKind::Postgres && external_id.contains('\0') {
            return Ok((0, Vec::new()));
        }
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let id_collation = self.id_collation();

        let mut count_args = FilterArguments::default();
        let count_predicate =
            self.scim_exact_predicate("external_id", external_id, true, &mut count_args);
        let count_sources: Vec<_> = sources
            .iter()
            .map(|(table, _)| {
                format!("SELECT id FROM {table} WHERE realm_id = $1 AND {count_predicate}")
            })
            .collect();
        let (total,): (i64,) = sqlx::query_as_with(
            AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM ({}) AS scim_external_id_matches",
                count_sources.join(" UNION ALL ")
            )),
            count_args.bind(realm_id)?,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let total = total.max(0) as usize;
        if limit == 0 || (after.is_none() && offset >= total) {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }

        let mut page_args = FilterArguments::default();
        let page_predicate =
            self.scim_exact_predicate("external_id", external_id, true, &mut page_args);
        let mut selects = Vec::with_capacity(sources.len());
        let mut has_anchor = false;
        for (table, rank) in sources {
            let Some(condition) = resource_condition(sort, rank, after, id_collation, 3) else {
                continue;
            };
            has_anchor |= !condition.is_empty();
            selects.push(format!(
                "SELECT id, CAST({rank} AS BIGINT) AS resource_type_rank FROM {table} WHERE realm_id = $1 AND {page_predicate}{condition}"
            ));
        }
        if selects.is_empty() {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }
        let order_by = self.resource_order(sort);
        let limit_parameter = if has_anchor { 4 } else { 3 };
        let offset_clause = if after.is_some() {
            String::new()
        } else {
            " OFFSET $4".to_owned()
        };
        let statement = AssertSqlSafe(format!(
            "SELECT id, resource_type_rank FROM ({}) AS resources ORDER BY {order_by} LIMIT ${limit_parameter}{offset_clause}",
            selects.join(" UNION ALL "),
        ));
        let encode_error = |error| storage_to_qid_error(sqlx::Error::Encode(error));
        let mut args = page_args.bind(realm_id)?;
        if let Some(cursor) = after.filter(|_| has_anchor) {
            args.add(cursor.id.as_str()).map_err(encode_error)?;
        }
        args.add(page_bound(limit)).map_err(encode_error)?;
        if after.is_none() {
            args.add(page_bound(offset)).map_err(encode_error)?;
        }
        let keys: Vec<(String, i64)> = sqlx::query_as_with(statement, args)
            .fetch_all(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?;
        let page = scim_resources_for_keys(&mut tx, realm_id.as_str(), keys).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }
}
