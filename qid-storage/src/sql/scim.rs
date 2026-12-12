use async_trait::async_trait;
use sqlx::{Arguments, any::AnyArguments};
use std::{collections::BTreeSet, fmt::Write};

use super::*;
use crate::{
    ScimCreate, ScimCreateError, ScimCustomFilter, ScimEnterpriseAttribute, ScimGroupAttribute,
    ScimGroupFilter, ScimGroupSort, ScimListFilter, ScimMutation, ScimMutationResult, ScimMutator,
    ScimResource, ScimResourceCursor, ScimResourceFilter, ScimResourceSort, ScimSubstring,
    ScimUserAttribute, ScimUserFilter, ScimUserSort,
    scim_filter::{
        caseless_equality_key, caseless_sort_key, complex_values, filter_keys, numeric_bounds,
        string_key, substring_keys, value_shape,
    },
    traits::AuxScimRow,
};

const SCIM_BACKFILL_BATCH_SIZE: usize = 128;
// Keep each ID lookup below SQLite's common 999-bind limit and fetch the
// request page in a handful of batched queries rather than one query per row.
const SCIM_RESOURCE_ID_BATCH_SIZE: usize = 500;

// Test-only rendezvous proving the cross-resource page reads from a single
// snapshot: the scoped query signals after its COUNT(s) and waits before
// materializing the page, so a concurrent commit cannot leak into it.
// Task-local so only the scoped query pauses; writer tasks proceed.
// Production builds never reference this gate.
#[cfg(test)]
pub(crate) struct ScimPageAfterCountGate {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static SCIM_PAGE_AFTER_COUNT_GATE: std::sync::Arc<ScimPageAfterCountGate>;
}

#[cfg(test)]
async fn scim_page_after_count_gate() {
    if let Ok(gate) = SCIM_PAGE_AFTER_COUNT_GATE.try_with(std::sync::Arc::clone) {
        gate.reached.notify_one();
        gate.release.notified().await;
    }
}

fn scim_id_batch_statement(table: &'static str, id_count: usize) -> String {
    let mut statement = format!("SELECT * FROM {table} WHERE realm_id = $1 AND id IN (");
    for index in 0..id_count {
        if index > 0 {
            statement.push_str(", ");
        }
        statement.push('$');
        statement.push_str(&(index + 2).to_string());
    }
    statement.push(')');
    statement
}

async fn scim_rows_for_ids<Row>(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    table: &'static str,
    realm: &str,
    ids: &[String],
) -> QidResult<Vec<Row>>
where
    Row: for<'r> sqlx::FromRow<'r, sqlx::any::AnyRow> + Send + Unpin,
{
    let encode_error = |error| storage_to_qid_error(sqlx::Error::Encode(error));
    let mut rows = Vec::with_capacity(ids.len());
    for ids in ids.chunks(SCIM_RESOURCE_ID_BATCH_SIZE) {
        let mut args = AnyArguments::default();
        args.add(realm).map_err(encode_error)?;
        for id in ids {
            args.add(id.as_str()).map_err(encode_error)?;
        }
        rows.extend(
            sqlx::query_as_with(
                AssertSqlSafe(scim_id_batch_statement(table, ids.len())),
                args,
            )
            .fetch_all(&mut **tx)
            .await
            .map_err(storage_to_qid_error)?,
        );
    }
    Ok(rows)
}

async fn scim_resources_for_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    realm: &str,
    keys: Vec<(String, i64)>,
) -> QidResult<Vec<ScimResource>> {
    let mut user_ids = Vec::new();
    let mut group_ids = Vec::new();
    let mut device_ids = Vec::new();
    let mut subscription_ids = Vec::new();
    for (id, rank) in &keys {
        match rank {
            0 => user_ids.push(id.clone()),
            1 => group_ids.push(id.clone()),
            2 => device_ids.push(id.clone()),
            _ => subscription_ids.push(id.clone()),
        }
    }
    let mut users: std::collections::HashMap<String, ScimUser> =
        scim_rows_for_ids::<ScimUserRow>(tx, "scim_users", realm, &user_ids)
            .await?
            .into_iter()
            .map(|row| {
                let user: ScimUser = row.into();
                (user.id.clone(), user)
            })
            .collect();
    let mut groups: std::collections::HashMap<String, ScimGroup> =
        scim_rows_for_ids::<ScimGroupRow>(tx, "scim_groups", realm, &group_ids)
            .await?
            .into_iter()
            .map(|row| {
                let group: ScimGroup = row.into();
                (group.id.clone(), group)
            })
            .collect();
    let mut devices: std::collections::HashMap<String, ScimDeviceRecord> =
        scim_rows_for_ids::<ScimDeviceRow>(tx, "scim_devices", realm, &device_ids)
            .await?
            .into_iter()
            .map(|row| {
                let id = row.id.clone();
                (id, row.into())
            })
            .collect();
    let mut subscriptions: std::collections::HashMap<String, ScimEventSubscriptionRecord> =
        scim_rows_for_ids::<ScimEventSubscriptionRow>(
            tx,
            "scim_event_subscriptions",
            realm,
            &subscription_ids,
        )
        .await?
        .into_iter()
        .map(|row| {
            let id = row.id.clone();
            (id, row.into())
        })
        .collect();
    keys.into_iter()
        .map(|(id, rank)| {
            match rank {
                0 => users.remove(&id).map(ScimResource::User),
                1 => groups.remove(&id).map(ScimResource::Group),
                2 => devices.remove(&id).map(ScimResource::Device),
                _ => subscriptions
                    .remove(&id)
                    .map(ScimResource::EventSubscription),
            }
            .ok_or_else(|| QidError::Internal {
                message: "SCIM row disappeared from same-view page query".into(),
            })
        })
        .collect()
}

fn scim_resource_key_after(
    id: &str,
    rank: u8,
    sort: ScimResourceSort,
    after: &ScimResourceCursor,
) -> bool {
    match sort {
        ScimResourceSort::TypeThenId => (rank, id) > (after.type_rank, after.id.as_str()),
        ScimResourceSort::Id => (id, rank) > (after.id.as_str(), after.type_rank),
    }
}

// User/group row updates can violate only the realm-scoped name constraint;
// auxiliary indexes are updated separately and keep their own storage errors.
fn scim_identity_mutation_error(error: sqlx::Error) -> QidError {
    unique_violation_to_qid_error(error, || QidError::UniqueViolation {
        message: "SCIM identity already exists".into(),
    })
}

enum FilterValue {
    Text(String),
    Bytes(Vec<u8>),
    Bool(bool),
}

#[derive(Default)]
struct FilterArguments(Vec<FilterValue>);

impl FilterArguments {
    fn push(&mut self, value: FilterValue) -> usize {
        self.0.push(value);
        // $1 always binds the realm.
        self.0.len() + 1
    }

    fn text(&mut self, value: impl Into<String>) -> usize {
        self.push(FilterValue::Text(value.into()))
    }

    fn bind(&self, realm: &RealmId) -> QidResult<AnyArguments> {
        let encode_error = |error| storage_to_qid_error(sqlx::Error::Encode(error));
        let mut args = AnyArguments::default();
        args.add(realm.as_str()).map_err(encode_error)?;
        for value in &self.0 {
            match value {
                FilterValue::Text(text) => args.add(text.as_str()),
                FilterValue::Bytes(bytes) => args.add(bytes.as_slice()),
                FilterValue::Bool(value) => args.add(*value),
            }
            .map_err(encode_error)?;
        }
        Ok(args)
    }
}

fn write_filter<F>(
    sql: &mut String,
    filter: &ScimListFilter<F>,
    predicate: &mut impl FnMut(&F) -> String,
) {
    use ScimListFilter::*;
    match filter {
        False => sql.push_str("FALSE"),
        Atom(atom) => {
            let _ = write!(sql, "({})", predicate(atom));
        }
        Not(child) => {
            // A missing value can yield SQL NULL. It did not match the child,
            // so negating the completed filter must include that row.
            sql.push_str("(NOT COALESCE(");
            write_filter(sql, child, predicate);
            sql.push_str(", FALSE))");
        }
        All(terms) | Any(terms) => {
            let all = matches!(filter, All(_));
            if terms.is_empty() {
                sql.push_str(if all { "TRUE" } else { "FALSE" });
                return;
            }
            sql.push('(');
            for (index, term) in terms.iter().enumerate() {
                if index != 0 {
                    sql.push_str(if all { " AND " } else { " OR " });
                }
                write_filter(sql, term, predicate);
            }
            sql.push(')');
        }
    }
}

fn scim_filter<F>(
    filter: &ScimListFilter<F>,
    predicate: impl Fn(&F, &mut FilterArguments) -> String,
) -> (String, FilterArguments) {
    let mut sql = String::new();
    let mut args = FilterArguments::default();
    write_filter(&mut sql, filter, &mut |atom| predicate(atom, &mut args));
    (sql, args)
}

#[derive(Clone, Copy)]
enum CustomProjection {
    Equality,
    NumericBounds,
    SubstringKeys,
}

impl CustomProjection {
    fn column(self) -> &'static str {
        match self {
            Self::Equality => "custom_filter_keys_json",
            Self::NumericBounds => "custom_numeric_bounds_json",
            Self::SubstringKeys => "custom_substring_keys_json",
        }
    }

    fn encode(self, attributes: &qid_core::models::ScimCustomAttributes) -> String {
        match self {
            Self::Equality => filter_keys(attributes),
            Self::NumericBounds => numeric_bounds(attributes),
            Self::SubstringKeys => substring_keys(attributes),
        }
    }
}

/// Identifiers of one multi-valued string projection (all compile-time constants).
struct ComplexValueIndex {
    resource: &'static str,
    json: &'static str,
    indexed: &'static str,
    table: &'static str,
    id: &'static str,
    key: &'static str,
}

impl ComplexValueIndex {
    const EMAILS: Self = Self {
        resource: "scim_users",
        json: "emails_json",
        indexed: "emails_indexed",
        table: "scim_user_email_values",
        id: "user_id",
        key: "email_key",
    };
    const MEMBERS: Self = Self {
        resource: "scim_groups",
        json: "members_json",
        indexed: "members_indexed",
        table: "scim_group_member_values",
        id: "group_id",
        key: "member_key",
    };

    fn predicate(&self, value: &str, args: &mut FilterArguments) -> String {
        let param = args.push(FilterValue::Bytes(caseless_equality_key(value)));
        self.matching_ids(self.matches_key(param))
    }

    fn present(&self) -> String {
        self.matching_ids(format!("length({}) > 0", self.key))
    }

    fn substring(
        &self,
        repo: &SqlRepository,
        op: ScimSubstring,
        value: &str,
        args: &mut FilterArguments,
    ) -> String {
        self.matching_ids(repo.scim_substring_predicate(
            self.key,
            op,
            &string_key(false, value),
            args,
        ))
    }

    fn matching_ids(&self, matches: String) -> String {
        let Self { table, id, .. } = self;
        format!("id IN (SELECT {id} FROM {table} WHERE realm_id = $1 AND {matches})")
    }

    fn matches_key(&self, param: usize) -> String {
        let key = self.key;
        // Both keys are non-null. Using IS NOT DISTINCT FROM for the
        // full-key recheck keeps SQLite's prefix index seek: `=` lets
        // it substitute the parameter into the indexed expression.
        format!(
            "{key} IS NOT DISTINCT FROM ${param} \
             AND COALESCE(substr({key}, 1, 128), {key}) = COALESCE(substr(${param}, 1, 128), ${param})"
        )
    }

    fn keys(values: &serde_json::Value) -> BTreeSet<Vec<u8>> {
        complex_values(values).map(caseless_equality_key).collect()
    }

    async fn insert(
        &self,
        conn: &mut AnyConnection,
        id: &str,
        realm_id: &str,
        values: &serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        self.insert_keys(conn, id, realm_id, Self::keys(values).iter())
            .await
    }

    async fn insert_keys<'a>(
        &self,
        conn: &mut AnyConnection,
        id: &str,
        realm_id: &str,
        keys: impl Iterator<Item = &'a Vec<u8>>,
    ) -> Result<(), sqlx::Error> {
        let mut keys = keys.peekable();
        if keys.peek().is_some() {
            let Self {
                table,
                id: id_column,
                key,
                ..
            } = self;
            let insert =
                format!("INSERT INTO {table} ({id_column}, realm_id, {key}) VALUES ($1, $2, $3)");
            for key in keys {
                sqlx::query(AssertSqlSafe(insert.as_str()))
                    .bind(id)
                    .bind(realm_id)
                    .bind(key.as_slice())
                    .execute(&mut *conn)
                    .await?;
            }
        }
        Ok(())
    }

    async fn mark_indexed(
        &self,
        conn: &mut AnyConnection,
        id: &str,
        realm_id: &str,
    ) -> Result<bool, sqlx::Error> {
        let Self {
            resource, indexed, ..
        } = self;
        let result = sqlx::query(AssertSqlSafe(format!(
            "UPDATE {resource} SET {indexed} = 1 WHERE id = $1 AND realm_id = $2 AND {indexed} IS NULL"
        )))
        .bind(id)
        .bind(realm_id)
        .execute(conn)
        .await?;
        Ok(result.rows_affected() != 0)
    }

    // The caller holds the resource's writer lock from reading the old JSON
    // through committing the new JSON and postings. Backfill uses that same lock.
    async fn update(
        &self,
        conn: &mut AnyConnection,
        id: &str,
        realm_id: &str,
        previous: &serde_json::Value,
        values: &serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        if previous == values {
            return Ok(());
        }
        let previous = Self::keys(previous);
        let keys = Self::keys(values);
        if previous == keys {
            return Ok(());
        }
        if self.mark_indexed(conn, id, realm_id).await? {
            // A pending row has no postings. Build the whole projection, not
            // just the delta; the marker commits atomically with the inserts.
            return self.insert_keys(conn, id, realm_id, keys.iter()).await;
        }

        let mut removed = previous.difference(&keys).peekable();
        if removed.peek().is_some() {
            let Self {
                table,
                id: id_column,
                ..
            } = self;
            let matches = self.matches_key(3);
            let delete = format!(
                "DELETE FROM {table} WHERE {id_column} = $1 AND realm_id = $2 AND {matches}"
            );
            for key in removed {
                sqlx::query(AssertSqlSafe(delete.as_str()))
                    .bind(id)
                    .bind(realm_id)
                    .bind(key.as_slice())
                    .execute(&mut *conn)
                    .await?;
            }
        }
        self.insert_keys(conn, id, realm_id, keys.difference(&previous))
            .await
    }
}

impl SqlRepository {
    pub(super) async fn backfill_scim_projections(&self) -> Result<(), MigrateError> {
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

    async fn backfill_scim_projection_batch(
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

    async fn backfill_user_string_keys_batch(&self) -> Result<usize, MigrateError> {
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

    async fn backfill_group_sort_keys_batch(&self) -> Result<usize, MigrateError> {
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

    async fn backfill_group_external_id_sort_keys_batch(&self) -> Result<usize, MigrateError> {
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

    async fn backfill_complex_values_batch(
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

    fn scim_id_collation(&self) -> &'static str {
        match self.database_kind {
            SqlDatabaseKind::Sqlite => "BINARY",
            SqlDatabaseKind::Postgres => r#""C""#,
        }
    }

    fn scim_id_order(&self, descending: bool) -> String {
        let direction = if descending { "DESC" } else { "ASC" };
        format!("id COLLATE {} {direction}", self.scim_id_collation())
    }

    fn scim_string_order(&self, column: &str, descending: bool, nullable: bool) -> String {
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

    async fn scim_page<Row, T>(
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

    fn scim_exact_predicate(
        &self,
        column: &'static str,
        value: &str,
        equal: bool,
        args: &mut FilterArguments,
    ) -> String {
        let present = format!("octet_length({column}) > 0");
        // PostgreSQL text cannot store or bind an actual zero byte.
        if matches!(self.database_kind, SqlDatabaseKind::Postgres) && value.contains('\0') {
            return if equal { "FALSE".into() } else { present };
        }
        let collation = self.scim_id_collation();
        let param = args.text(value);
        if !equal {
            return format!("{present} AND {column} COLLATE {collation} <> ${param}");
        }
        // Probe the primary key or external ID prefix index, then verify exact bytes.
        let probe = if column == "id" {
            format!("id = ${param}")
        } else {
            format!("substr(external_id, 1, 128) COLLATE {collation} = substr(${param}, 1, 128)")
        };
        format!("{probe} AND {column} COLLATE {collation} = ${param}")
    }

    fn scim_resource_type_table(resource_type: &str) -> Option<(&'static str, u8)> {
        let rank = ScimResourceFilter::resource_type_rank_for(resource_type)?;
        let table = match rank {
            0 => "scim_users",
            1 => "scim_groups",
            2 => "scim_devices",
            3 => "scim_event_subscriptions",
            _ => return None,
        };
        Some((table, rank))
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
        let Some((table, rank)) = Self::scim_resource_type_table(resource_type) else {
            return Ok((0, Vec::new()));
        };
        // One snapshot transaction is the same-view snapshot: the filtered
        // COUNT and the bounded page read the same snapshot, and only the
        // requested page keys plus their rows are fetched with
        // database-bounded LIMIT/OFFSET.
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
        if limit == 0 || (after.is_none() && offset >= total) {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }
        // Single-type pages keep ID-ascending order under both sorts; the
        // cursor tuple only decides the seek bound for the selected rank.
        let id_collation = self.scim_id_collation();
        let condition = match (sort, after) {
            (ScimResourceSort::TypeThenId, Some(cursor)) if rank < cursor.type_rank => {
                tx.commit().await.map_err(storage_to_qid_error)?;
                return Ok((total, Vec::new()));
            }
            (ScimResourceSort::TypeThenId, Some(cursor)) if rank > cursor.type_rank => {
                String::new()
            }
            (ScimResourceSort::Id, Some(cursor)) if rank > cursor.type_rank => {
                " AND id COLLATE ".to_owned() + id_collation + " >= $2 COLLATE " + id_collation
            }
            (_, Some(_)) => {
                " AND id COLLATE ".to_owned() + id_collation + " > $2 COLLATE " + id_collation
            }
            _ => String::new(),
        };
        // A TypeThenId continuation from a lower-rank type needs no anchor
        // predicate; keep positional parameters dense so PostgreSQL never
        // sees a LIMIT $3 without a $2.
        let has_anchor = after.is_some() && !condition.is_empty();
        let (limit_param, offset_clause) = if has_anchor {
            (3usize, String::new())
        } else if after.is_some() {
            (2usize, String::new())
        } else {
            (2usize, " OFFSET $3".to_owned())
        };
        let statement = AssertSqlSafe(format!(
            "SELECT id, CAST({rank} AS BIGINT) AS resource_type_rank FROM {table} WHERE realm_id = $1{condition} ORDER BY id COLLATE {id_collation} ASC LIMIT ${limit_param}{offset_clause}"
        ));
        let keys: Vec<(String, i64)> = if has_anchor {
            let anchor = after.map(|cursor| cursor.id.as_str()).unwrap_or("");
            sqlx::query_as(statement)
                .bind(realm)
                .bind(anchor)
                .bind(page_bound(limit))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        } else if after.is_some() {
            sqlx::query_as(statement)
                .bind(realm)
                .bind(page_bound(limit))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as(statement)
                .bind(realm)
                .bind(page_bound(limit))
                .bind(page_bound(offset))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        };
        let page = scim_resources_for_keys(&mut tx, realm, keys).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }

    async fn query_scim_external_id_page(
        &self,
        realm_id: &RealmId,
        sort: ScimResourceSort,
        external_id: &str,
        offset: usize,
        after: Option<&ScimResourceCursor>,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimResource>)> {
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
        let id_collation = self.scim_id_collation();
        let sources = [("scim_users", 0u8), ("scim_groups", 1), ("scim_devices", 2)];

        let mut count_args = FilterArguments::default();
        let count_predicate =
            self.scim_exact_predicate("external_id", external_id, true, &mut count_args);
        let count_sources = sources.map(|(table, _)| {
            format!("SELECT id FROM {table} WHERE realm_id = $1 AND {count_predicate}")
        });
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
        let anchor_parameter = if after.is_some() { 3 } else { 0 };
        let mut selects = Vec::with_capacity(sources.len());
        for (table, rank) in sources {
            if let Some(cursor) = after
                && sort == ScimResourceSort::TypeThenId
                && rank < cursor.type_rank
            {
                continue;
            }
            let condition = match (sort, after) {
                (ScimResourceSort::TypeThenId, Some(cursor)) if rank == cursor.type_rank => {
                    format!(
                        " AND id COLLATE {id_collation} > ${anchor_parameter} COLLATE {id_collation}"
                    )
                }
                (ScimResourceSort::Id, Some(cursor)) if rank > cursor.type_rank => {
                    format!(
                        " AND id COLLATE {id_collation} >= ${anchor_parameter} COLLATE {id_collation}"
                    )
                }
                (ScimResourceSort::Id, Some(_)) => {
                    format!(
                        " AND id COLLATE {id_collation} > ${anchor_parameter} COLLATE {id_collation}"
                    )
                }
                _ => String::new(),
            };
            selects.push(format!(
                "SELECT id, {rank} AS resource_type_rank FROM {table} WHERE realm_id = $1 AND {page_predicate}{condition}"
            ));
        }
        if selects.is_empty() {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }
        let order_by = match sort {
            ScimResourceSort::TypeThenId => {
                format!("resource_type_rank ASC, id COLLATE {id_collation} ASC")
            }
            ScimResourceSort::Id => {
                format!("id COLLATE {id_collation} ASC, resource_type_rank ASC")
            }
        };
        let limit_parameter = if after.is_some() { 4 } else { 3 };
        let offset_clause = if after.is_some() {
            String::new()
        } else {
            " OFFSET $4".to_owned()
        };
        let statement = AssertSqlSafe(format!(
            "SELECT id, resource_type_rank FROM ({}) ORDER BY {order_by} LIMIT ${limit_parameter}{offset_clause}",
            selects.join(" UNION ALL "),
        ));
        let encode_error = |error| storage_to_qid_error(sqlx::Error::Encode(error));
        let mut args = page_args.bind(realm_id)?;
        if let Some(cursor) = after {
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

    fn scim_text_bytes(&self, text: &str) -> String {
        match self.database_kind {
            SqlDatabaseKind::Sqlite => format!("CAST({text} AS BLOB)"),
            SqlDatabaseKind::Postgres => format!("convert_to({text}, 'UTF8')"),
        }
    }

    fn scim_substring_predicate(
        &self,
        bytes: &str,
        op: ScimSubstring,
        value: &str,
        args: &mut FilterArguments,
    ) -> String {
        if value.is_empty() {
            return format!("length({bytes}) > 0");
        }
        // Both operands are bytes: no collation, wildcard, or NUL rules apply.
        let param = args.push(FilterValue::Bytes(value.as_bytes().to_vec()));
        if op == ScimSubstring::Contains {
            return match self.database_kind {
                SqlDatabaseKind::Sqlite => format!("instr({bytes}, ${param}) > 0"),
                SqlDatabaseKind::Postgres => format!("position(${param} IN {bytes}) > 0"),
            };
        }
        let len = format!("length(${param})");
        let slice = match (op, self.database_kind) {
            (ScimSubstring::StartsWith, _) => format!("substr({bytes}, 1, {len})"),
            (_, SqlDatabaseKind::Sqlite) => format!("substr({bytes}, -{len})"),
            (_, SqlDatabaseKind::Postgres) => {
                format!("substr({bytes}, length({bytes}) - {len} + 1)")
            }
        };
        // A slice of a shorter stored string cannot equal the literal.
        format!("{slice} = ${param}")
    }

    fn scim_user_predicate(&self, filter: &ScimUserFilter, args: &mut FilterArguments) -> String {
        match filter {
            ScimUserFilter::UserName(value) => {
                caseless_predicate("user_name_filter_key", value, true, args)
            }
            ScimUserFilter::EmailValue(value) => ComplexValueIndex::EMAILS.predicate(value, args),
            ScimUserFilter::Id(value) => self.scim_exact_predicate("id", value, true, args),
            ScimUserFilter::ExternalId(value) => {
                self.scim_exact_predicate("external_id", value, true, args)
            }
            ScimUserFilter::Active(value) => {
                format!("(active <> 0) = ${}", args.push(FilterValue::Bool(*value)))
            }
            ScimUserFilter::Enterprise(attribute, value) => {
                caseless_predicate(enterprise_key_column(*attribute), value, true, args)
            }
            ScimUserFilter::UserNameNotEqual(value) => {
                caseless_predicate("user_name_filter_key", value, false, args)
            }
            ScimUserFilter::IdNotEqual(value) => {
                self.scim_exact_predicate("id", value, false, args)
            }
            ScimUserFilter::ExternalIdNotEqual(value) => {
                self.scim_exact_predicate("external_id", value, false, args)
            }
            ScimUserFilter::ActiveNotEqual(value) => {
                format!("(active <> 0) <> ${}", args.push(FilterValue::Bool(*value)))
            }
            ScimUserFilter::EnterpriseNotEqual(attribute, value) => {
                caseless_predicate(enterprise_key_column(*attribute), value, false, args)
            }
            ScimUserFilter::EmailValueSubstring(op, value) => {
                ComplexValueIndex::EMAILS.substring(self, *op, value, args)
            }
            ScimUserFilter::UserNameSubstring(op, value) => self.scim_substring_predicate(
                "user_name_filter_key",
                *op,
                &string_key(false, value),
                args,
            ),
            ScimUserFilter::IdSubstring(op, value) => {
                self.scim_substring_predicate(&self.scim_text_bytes("id"), *op, value, args)
            }
            ScimUserFilter::ExternalIdSubstring(op, value) => self.scim_substring_predicate(
                &self.scim_text_bytes("external_id"),
                *op,
                value,
                args,
            ),
            ScimUserFilter::EnterpriseSubstring(attribute, op, value) => self
                .scim_substring_predicate(
                    enterprise_key_column(*attribute),
                    *op,
                    &string_key(false, value),
                    args,
                ),
            ScimUserFilter::Present(attribute) => match attribute {
                ScimUserAttribute::EmailValue => ComplexValueIndex::EMAILS.present(),
                ScimUserAttribute::UserName => "octet_length(user_name) > 0".into(),
                ScimUserAttribute::Id => "octet_length(id) > 0".into(),
                ScimUserAttribute::ExternalId => "octet_length(external_id) > 0".into(),
                ScimUserAttribute::Active => "active IS NOT NULL".into(),
                ScimUserAttribute::Enterprise(attribute) => {
                    format!("length({}) > 0", enterprise_key_column(*attribute))
                }
            },
            ScimUserFilter::Custom {
                schema,
                attribute,
                multi_valued,
                predicate,
            } => {
                if let ScimCustomFilter::Range(range) = predicate {
                    // ANY is equivalent to comparing the largest candidate for
                    // lower bounds, or the smallest candidate for upper bounds.
                    let kind = range.kind.name();
                    let shape = value_shape(*multi_valued);
                    let bound = range.comparison.bound();
                    let (value, collation) = match self.database_kind {
                        SqlDatabaseKind::Sqlite => {
                            let path = args.text(format!(
                                "$.{}.{}.{kind}.{shape}.{bound}",
                                serde_json::json!(schema),
                                serde_json::json!(attribute),
                            ));
                            (
                                format!("json_extract(custom_numeric_bounds_json, ${path})"),
                                "BINARY",
                            )
                        }
                        SqlDatabaseKind::Postgres => {
                            let schema = args.text(schema.as_str());
                            let attribute = args.text(attribute.as_str());
                            (
                                format!(
                                    "jsonb_extract_path_text(custom_numeric_bounds_json::jsonb, CAST(${schema} AS text), CAST(${attribute} AS text), '{kind}', '{shape}', '{bound}')"
                                ),
                                r#""C""#,
                            )
                        }
                    };
                    let op = range.comparison.sql_operator();
                    let key = args.text(range.key.as_str());
                    return format!("{value} COLLATE {collation} {op} ${key}");
                }
                if let ScimCustomFilter::Substring(filter) = predicate {
                    let shape = value_shape(*multi_valued);
                    let mode = filter.mode();
                    let (items, bytes) = match self.database_kind {
                        SqlDatabaseKind::Sqlite => {
                            let path = args.text(format!(
                                "$.{}.{}.{shape}.{mode}",
                                serde_json::json!(schema),
                                serde_json::json!(attribute),
                            ));
                            (
                                format!("json_each(custom_substring_keys_json, ${path})"),
                                "unhex(item.value)",
                            )
                        }
                        SqlDatabaseKind::Postgres => {
                            let schema = args.text(schema.as_str());
                            let attribute = args.text(attribute.as_str());
                            (
                                format!(
                                    "jsonb_array_elements_text(jsonb_extract_path(custom_substring_keys_json::jsonb, CAST(${schema} AS text), CAST(${attribute} AS text), '{shape}', '{mode}'))"
                                ),
                                "decode(item.value, 'hex')",
                            )
                        }
                    };
                    let condition =
                        self.scim_substring_predicate(bytes, filter.comparison, &filter.key, args);
                    return format!("EXISTS (SELECT 1 FROM {items} AS item WHERE {condition})");
                }
                let (key, unequal_prefix) = match predicate {
                    ScimCustomFilter::Eq(value) | ScimCustomFilter::Ne(value) => {
                        let key = args.text(value.sql_key(*multi_valued));
                        let prefix = matches!(predicate, ScimCustomFilter::Ne(_)).then(|| {
                            let prefix = value.sql_prefix(*multi_valued);
                            (prefix.len(), args.text(prefix))
                        });
                        (Some(key), prefix)
                    }
                    _ => (None, None),
                };
                let (items, collation) = match self.database_kind {
                    SqlDatabaseKind::Sqlite => {
                        let path = args.text(format!(
                            "$.{}.{}",
                            serde_json::json!(schema),
                            serde_json::json!(attribute)
                        ));
                        (
                            format!("json_each(custom_filter_keys_json, ${path})"),
                            "BINARY",
                        )
                    }
                    SqlDatabaseKind::Postgres => {
                        let schema = args.text(schema.as_str());
                        let attribute = args.text(attribute.as_str());
                        let keys = format!(
                            "(custom_filter_keys_json::jsonb -> CAST(${schema} AS text) -> CAST(${attribute} AS text))"
                        );
                        if let (Some(key), None) = (key, unequal_prefix) {
                            return format!("{keys} @> jsonb_build_array(CAST(${key} AS text))");
                        }
                        (format!("jsonb_array_elements_text({keys})"), r#""C""#)
                    }
                };
                let condition = if let Some(key) = key {
                    if let Some((len, prefix)) = unequal_prefix {
                        // Find one unequal key of the same type and shape, not
                        // the absence of an equal key anywhere in the array.
                        format!(
                            "substr(item.value, 1, {len}) COLLATE {collation} = ${prefix} AND item.value COLLATE {collation} <> ${key}"
                        )
                    } else {
                        format!("item.value COLLATE {collation} = ${key}")
                    }
                } else {
                    // The equality projection already encodes every primitive without
                    // casting the raw JSON (which can contain NULs or huge numbers).
                    // Require the configured shape and exclude both empty string tokens.
                    let (shape, start) = if *multi_valued {
                        ("LIKE", 2)
                    } else {
                        ("NOT LIKE", 1)
                    };
                    format!(
                        r#"item.value COLLATE {collation} {shape} 'a%' AND substr(item.value, {start}) COLLATE {collation} NOT IN ('s""', 'c""')"#
                    )
                };
                format!("EXISTS (SELECT 1 FROM {items} AS item WHERE {condition})")
            }
        }
    }

    fn scim_group_predicate(&self, filter: &ScimGroupFilter, args: &mut FilterArguments) -> String {
        match filter {
            ScimGroupFilter::DisplayName(value) => {
                caseless_predicate("display_name_filter_key", value, true, args)
            }
            ScimGroupFilter::Id(value) => self.scim_exact_predicate("id", value, true, args),
            ScimGroupFilter::ExternalId(value) => {
                self.scim_exact_predicate("external_id", value, true, args)
            }
            ScimGroupFilter::MemberValue(value) => {
                ComplexValueIndex::MEMBERS.predicate(value, args)
            }
            ScimGroupFilter::DisplayNameNotEqual(value) => {
                caseless_predicate("display_name_filter_key", value, false, args)
            }
            ScimGroupFilter::IdNotEqual(value) => {
                self.scim_exact_predicate("id", value, false, args)
            }
            ScimGroupFilter::ExternalIdNotEqual(value) => {
                self.scim_exact_predicate("external_id", value, false, args)
            }
            ScimGroupFilter::Substring(attribute, op, value) => match attribute {
                ScimGroupAttribute::MemberValue => {
                    ComplexValueIndex::MEMBERS.substring(self, *op, value, args)
                }
                ScimGroupAttribute::DisplayName => self.scim_substring_predicate(
                    "display_name_filter_key",
                    *op,
                    &string_key(false, value),
                    args,
                ),
                ScimGroupAttribute::Id => {
                    self.scim_substring_predicate(&self.scim_text_bytes("id"), *op, value, args)
                }
                ScimGroupAttribute::ExternalId => self.scim_substring_predicate(
                    &self.scim_text_bytes("external_id"),
                    *op,
                    value,
                    args,
                ),
            },
            ScimGroupFilter::Present(ScimGroupAttribute::MemberValue) => {
                ComplexValueIndex::MEMBERS.present()
            }
            ScimGroupFilter::Present(ScimGroupAttribute::DisplayName) => {
                "octet_length(display_name) > 0".into()
            }
            ScimGroupFilter::Present(ScimGroupAttribute::Id) => "octet_length(id) > 0".into(),
            ScimGroupFilter::Present(ScimGroupAttribute::ExternalId) => {
                "octet_length(external_id) > 0".into()
            }
        }
    }
}

fn enterprise_key_column(attribute: ScimEnterpriseAttribute) -> &'static str {
    use ScimEnterpriseAttribute::*;
    match attribute {
        Department => "department_filter_key",
        EmployeeNumber => "employee_number_filter_key",
        CostCenter => "cost_center_filter_key",
        Organization => "organization_filter_key",
        Division => "division_filter_key",
    }
}

fn caseless_predicate(
    column: &str,
    value: &str,
    equal: bool,
    args: &mut FilterArguments,
) -> String {
    let param = args.push(FilterValue::Bytes(caseless_equality_key(value)));
    if !equal {
        format!("length({column}) > 0 AND {column} <> ${param}")
    } else if matches!(column, "user_name_filter_key" | "display_name_filter_key") {
        format!("{column} = ${param} AND substr({column}, 1, 128) = substr(${param}, 1, 128)")
    } else {
        format!("{column} = ${param}")
    }
}

// The SQL callers append these bindings in this order, in the same statement
// as they persist (or backfill) the source values.
pub(super) fn bind_scim_user_keys<'q>(
    query: sqlx::query::Query<'q, sqlx::Any, AnyArguments>,
    user: &'q ScimUser,
) -> sqlx::query::Query<'q, sqlx::Any, AnyArguments> {
    bind_scim_user_name_and_enterprise_keys(query, &user.user_name, &user.enterprise_json)
        .bind(user.external_id.as_deref().map(str::as_bytes))
}

fn bind_scim_user_name_and_enterprise_keys<'q>(
    query: sqlx::query::Query<'q, sqlx::Any, AnyArguments>,
    user_name: &str,
    enterprise: &serde_json::Value,
) -> sqlx::query::Query<'q, sqlx::Any, AnyArguments> {
    use ScimEnterpriseAttribute::*;
    [
        Department,
        EmployeeNumber,
        CostCenter,
        Organization,
        Division,
    ]
    .into_iter()
    .fold(
        query.bind(caseless_equality_key(user_name)),
        |query, attribute| {
            query.bind(
                enterprise
                    .get(attribute.key())
                    .and_then(serde_json::Value::as_str)
                    .map(caseless_equality_key),
            )
        },
    )
    .bind(caseless_sort_key(user_name))
}

fn encode_custom_attributes(user: &ScimUser) -> QidResult<String> {
    serde_json::to_string(&user.custom_attributes).map_err(|_| QidError::Internal {
        message: "SCIM custom attribute serialization failed".into(),
    })
}

fn sqlite_deprovisioned_at(value: Option<u64>) -> QidResult<Option<i64>> {
    value
        .map(|value| {
            i64::try_from(value).map_err(|_| QidError::BadRequest {
                message: "deprovisioned_at exceeds the supported SQL timestamp range".to_string(),
            })
        })
        .transpose()
}

#[derive(sqlx::FromRow)]
struct ScimDeviceRow {
    id: String,
    realm_id: String,
    active: i64,
    external_id: Option<String>,
    display_name: Option<String>,
    mud_url: Option<String>,
    manufacturer: Option<String>,
    model: Option<String>,
    os: Option<String>,
    os_version: Option<String>,
    last_seen: Option<i64>,
}

impl From<ScimDeviceRow> for ScimDeviceRecord {
    fn from(row: ScimDeviceRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            active: row.active != 0,
            external_id: row.external_id,
            display_name: row.display_name,
            mud_url: row.mud_url,
            manufacturer: row.manufacturer,
            model: row.model,
            os: row.os,
            os_version: row.os_version,
            last_seen: row.last_seen.map(|value| value as u64),
        }
    }
}

#[derive(sqlx::FromRow)]
struct ScimEventSubscriptionRow {
    id: String,
    realm_id: String,
    callback_url: String,
    event_types_json: String,
    enabled: i64,
    created_at: i64,
}

impl From<ScimEventSubscriptionRow> for ScimEventSubscriptionRecord {
    fn from(row: ScimEventSubscriptionRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            callback_url: row.callback_url,
            event_types: serde_json::from_str(&row.event_types_json).unwrap_or_default(),
            enabled: row.enabled != 0,
            created_at: row.created_at as u64,
        }
    }
}

async fn insert_scim_user(conn: &mut AnyConnection, user: &ScimUser) -> QidResult<()> {
    // The table holds the invariant: the record ID is the primary key
    // and (realm_id, user_name) is unique. Either violation is a
    // create-only refusal, so the failed insert changes no row. No
    // pre-read precedes the write; only a unique violation becomes a
    // conflict, every other storage error is preserved.
    let deprovisioned_at = sqlite_deprovisioned_at(user.deprovisioned_at)?;
    let insert = sqlx::query(
        "INSERT INTO scim_users (id, realm_id, external_id, user_name, name_json, emails_json, enterprise_json, directory_provider_id, deprovisioned_at, active, custom_attributes_json, custom_filter_keys_json, custom_numeric_bounds_json, custom_substring_keys_json, user_name_filter_key, department_filter_key, employee_number_filter_key, cost_center_filter_key, organization_filter_key, division_filter_key, user_name_sort_key, external_id_sort_key, emails_indexed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, 1)",
    )
    .bind(&user.id)
    .bind(&user.realm_id)
    .bind(&user.external_id)
    .bind(&user.user_name)
    .bind(user.name_json.to_string())
    .bind(user.emails_json.to_string())
    .bind(user.enterprise_json.to_string())
    .bind(&user.directory_provider_id)
    .bind(deprovisioned_at)
    .bind(user.active as i64)
    .bind(encode_custom_attributes(user)?)
    .bind(filter_keys(&user.custom_attributes))
    .bind(numeric_bounds(&user.custom_attributes))
    .bind(substring_keys(&user.custom_attributes));
    bind_scim_user_keys(insert, user)
        .execute(&mut *conn)
        .await
        .map_err(|error| {
            unique_violation_to_qid_error(error, || QidError::Conflict {
                message: format!(
                    "SCIM user id {} or user name {} already exists in realm {}",
                    user.id, user.user_name, user.realm_id
                ),
            })
        })?;
    update_scim_user_email_values(conn, None, user).await
}

pub(super) async fn update_scim_user_email_values(
    conn: &mut AnyConnection,
    previous: Option<&ScimUser>,
    user: &ScimUser,
) -> QidResult<()> {
    let index = ComplexValueIndex::EMAILS;
    match previous {
        Some(previous) => {
            index
                .update(
                    conn,
                    &user.id,
                    &user.realm_id,
                    &previous.emails_json,
                    &user.emails_json,
                )
                .await
        }
        None => {
            index
                .insert(conn, &user.id, &user.realm_id, &user.emails_json)
                .await
        }
    }
    .map_err(storage_to_qid_error)
}

fn bind_scim_group_sort_keys<'q>(
    query: sqlx::query::Query<'q, sqlx::Any, AnyArguments>,
    display_name: &str,
    external_id: Option<&'q str>,
) -> sqlx::query::Query<'q, sqlx::Any, AnyArguments> {
    query
        .bind(caseless_sort_key(display_name))
        .bind(external_id.map(str::as_bytes))
}

async fn insert_scim_group(conn: &mut AnyConnection, group: &ScimGroup) -> QidResult<()> {
    // The table holds the invariant: the record ID is the primary key
    // and (realm_id, display_name) is unique. Either violation is a
    // create-only refusal, so the failed insert changes no row. No
    // pre-read precedes the write; only a unique violation becomes a
    // conflict, every other storage error is preserved.
    bind_scim_group_sort_keys(sqlx::query(
        "INSERT INTO scim_groups (id, realm_id, display_name, members_json, external_id, display_name_filter_key, display_name_sort_key, external_id_sort_key, members_indexed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1)",
    )
    .bind(&group.id)
    .bind(&group.realm_id)
    .bind(&group.display_name)
    .bind(group.members_json.to_string())
    .bind(&group.external_id)
    .bind(caseless_equality_key(&group.display_name)), &group.display_name, group.external_id.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(|error| {
        unique_violation_to_qid_error(error, || QidError::Conflict {
            message: format!(
                "SCIM group id {} or display name {} already exists in realm {}",
                group.id, group.display_name, group.realm_id
            ),
        })
    })?;
    ComplexValueIndex::MEMBERS
        .insert(conn, &group.id, &group.realm_id, &group.members_json)
        .await
        .map_err(storage_to_qid_error)
}

#[async_trait]
impl ScimRepository for SqlRepository {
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
        let batch_error = |error| ScimCreateError {
            index: None,
            error: storage_to_qid_error(error),
        };
        let mut tx = self.pool.begin().await.map_err(batch_error)?;
        for (index, record) in records.iter().enumerate() {
            match record {
                ScimCreate::User(user) => insert_scim_user(&mut tx, user).await,
                ScimCreate::Group(group) => insert_scim_group(&mut tx, group).await,
            }
            .map_err(|error| ScimCreateError {
                index: Some(index),
                error,
            })?;
        }
        tx.commit().await.map_err(batch_error)
    }

    async fn create_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        insert_scim_user(&mut tx, user).await?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn get_scim_user(&self, id: &str) -> QidResult<Option<ScimUser>> {
        let row: Option<ScimUserRow> = sqlx::query_as("SELECT * FROM scim_users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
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
        let rows: Vec<ScimUserRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT * FROM scim_users WHERE realm_id = $1 ORDER BY {} LIMIT $2 OFFSET $3",
            self.scim_id_order(false)
        )))
        .bind(realm_id.as_str())
        .bind(page_bound(limit))
        .bind(page_bound(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn query_scim_users(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimUserFilter>>,
        sort: ScimUserSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimUser>)> {
        let order = match sort {
            ScimUserSort::Id => self.scim_id_order(false),
            ScimUserSort::IdDescending => self.scim_id_order(true),
            ScimUserSort::UserNameAscending | ScimUserSort::UserNameDescending => self
                .scim_string_order(
                    "user_name_sort_key",
                    matches!(sort, ScimUserSort::UserNameDescending),
                    false,
                ),
            ScimUserSort::ExternalId { descending } => {
                self.scim_string_order("external_id_sort_key", descending, true)
            }
        };
        self.scim_page::<ScimUserRow, _>(
            ("scim_users", &order),
            filter.map(|filter| {
                scim_filter(filter, |atom, args| self.scim_user_predicate(atom, args))
            }),
            realm_id,
            offset,
            limit,
        )
        .await
    }

    async fn count_scim_users(&self, realm_id: &RealmId) -> QidResult<usize> {
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_users WHERE realm_id = $1")
                .bind(realm_id.as_str())
                .fetch_one(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(count.max(0) as usize)
    }

    async fn update_scim_user(&self, user: &ScimUser) -> QidResult<()> {
        self.mutate_scim_user(
            &user.id,
            Box::new(|_| Ok(ScimMutation::Replace(user.clone()))),
        )
        .await
        .map(|_| ())
    }

    async fn mutate_scim_user(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimUser>,
    ) -> QidResult<Option<ScimMutationResult<ScimUser>>> {
        let (mut tx, current) = self
            .lock_scim_row::<ScimUserRow>(
                "SELECT * FROM scim_users WHERE id = $1",
                "SELECT * FROM scim_users WHERE id = $1 FOR UPDATE",
                id,
            )
            .await?;
        let Some(current) = current else {
            return Ok(None);
        };
        let current: ScimUser = current.into();
        let (resource, changed) = match mutation(&current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => (current, false),
            ScimMutation::Replace(replacement) => {
                if replacement.id != current.id || replacement.realm_id != current.realm_id {
                    return Err(QidError::BadRequest {
                        message: "serialized mutation cannot change resource identity".into(),
                    });
                }
                let update = sqlx::query("UPDATE scim_users SET external_id = $1, user_name = $2, name_json = $3, emails_json = $4, enterprise_json = $5, directory_provider_id = $6, deprovisioned_at = $7, active = $8, updated_at = $9, custom_attributes_json = $10, custom_filter_keys_json = $11, custom_numeric_bounds_json = $12, custom_substring_keys_json = $13, user_name_filter_key = $14, department_filter_key = $15, employee_number_filter_key = $16, cost_center_filter_key = $17, organization_filter_key = $18, division_filter_key = $19, user_name_sort_key = $20, external_id_sort_key = $21 WHERE id = $22")
                    .bind(&replacement.external_id)
                    .bind(&replacement.user_name)
                    .bind(replacement.name_json.to_string())
                    .bind(replacement.emails_json.to_string())
                    .bind(replacement.enterprise_json.to_string())
                    .bind(&replacement.directory_provider_id)
                    .bind(sqlite_deprovisioned_at(replacement.deprovisioned_at)?)
                    .bind(replacement.active as i64)
                    .bind(qid_core::util::now_seconds() as i64)
                    .bind(encode_custom_attributes(&replacement)?)
                    .bind(filter_keys(&replacement.custom_attributes))
                    .bind(numeric_bounds(&replacement.custom_attributes))
                    .bind(substring_keys(&replacement.custom_attributes));
                bind_scim_user_keys(update, &replacement)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(scim_identity_mutation_error)?;
                update_scim_user_email_values(&mut tx, Some(&current), &replacement).await?;
                (replacement, true)
            }
            ScimMutation::Delete => {
                delete_scim_row(&mut *tx, "DELETE FROM scim_users WHERE id = $1", id).await?;
                (current, true)
            }
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(Some(ScimMutationResult { resource, changed }))
    }

    async fn create_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        let mut tx = self.pool.begin().await.map_err(storage_to_qid_error)?;
        insert_scim_group(&mut tx, group).await?;
        tx.commit().await.map_err(storage_to_qid_error)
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
        let rows: Vec<ScimGroupRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT * FROM scim_groups WHERE realm_id = $1 ORDER BY {} LIMIT $2 OFFSET $3",
            self.scim_id_order(false)
        )))
        .bind(realm_id.as_str())
        .bind(page_bound(limit))
        .bind(page_bound(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn query_scim_groups(
        &self,
        realm_id: &RealmId,
        filter: Option<&ScimListFilter<ScimGroupFilter>>,
        sort: ScimGroupSort,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimGroup>)> {
        let order = match sort {
            ScimGroupSort::Id => self.scim_id_order(false),
            ScimGroupSort::IdDescending => self.scim_id_order(true),
            ScimGroupSort::DisplayName { descending } => {
                self.scim_string_order("display_name_sort_key", descending, false)
            }
            ScimGroupSort::ExternalId { descending } => {
                self.scim_string_order("external_id_sort_key", descending, true)
            }
        };
        self.scim_page::<ScimGroupRow, _>(
            ("scim_groups", &order),
            filter.map(|filter| {
                scim_filter(filter, |atom, args| self.scim_group_predicate(atom, args))
            }),
            realm_id,
            offset,
            limit,
        )
        .await
    }

    async fn count_scim_groups(&self, realm_id: &RealmId) -> QidResult<usize> {
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_groups WHERE realm_id = $1")
                .bind(realm_id.as_str())
                .fetch_one(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(count.max(0) as usize)
    }

    async fn get_scim_group(&self, id: &str) -> QidResult<Option<ScimGroup>> {
        let row: Option<ScimGroupRow> = sqlx::query_as("SELECT * FROM scim_groups WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn update_scim_group(&self, group: &ScimGroup) -> QidResult<()> {
        self.mutate_scim_group(
            &group.id,
            Box::new(|_| Ok(ScimMutation::Replace(group.clone()))),
        )
        .await
        .map(|_| ())
    }

    async fn mutate_scim_group(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimGroup>,
    ) -> QidResult<Option<ScimMutationResult<ScimGroup>>> {
        let (mut tx, current) = self
            .lock_scim_row::<ScimGroupRow>(
                "SELECT * FROM scim_groups WHERE id = $1",
                "SELECT * FROM scim_groups WHERE id = $1 FOR UPDATE",
                id,
            )
            .await?;
        let Some(current) = current else {
            return Ok(None);
        };
        let current: ScimGroup = current.into();
        let (resource, changed) = match mutation(&current)? {
            ScimMutation::Reject => return Ok(None),
            ScimMutation::Unchanged => (current, false),
            ScimMutation::Replace(replacement) => {
                if replacement.id != current.id || replacement.realm_id != current.realm_id {
                    return Err(QidError::BadRequest {
                        message: "serialized mutation cannot change resource identity".into(),
                    });
                }
                bind_scim_group_sort_keys(sqlx::query("UPDATE scim_groups SET display_name = $1, members_json = $2, updated_at = $3, external_id = $4, display_name_filter_key = $5, display_name_sort_key = $6, external_id_sort_key = $7 WHERE id = $8")
                    .bind(&replacement.display_name)
                    .bind(replacement.members_json.to_string())
                    .bind(qid_core::util::now_seconds() as i64)
                    .bind(&replacement.external_id)
                    .bind(caseless_equality_key(&replacement.display_name)), &replacement.display_name, replacement.external_id.as_deref())
                    .bind(id)
                    .execute(&mut *tx).await.map_err(scim_identity_mutation_error)?;
                ComplexValueIndex::MEMBERS
                    .update(
                        &mut tx,
                        id,
                        &replacement.realm_id,
                        &current.members_json,
                        &replacement.members_json,
                    )
                    .await
                    .map_err(storage_to_qid_error)?;
                (replacement, true)
            }
            ScimMutation::Delete => {
                delete_scim_row(&mut *tx, "DELETE FROM scim_groups WHERE id = $1", id).await?;
                (current, true)
            }
        };
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok(Some(ScimMutationResult { resource, changed }))
    }

    async fn create_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        self.write_scim_device(device, true).await
    }

    async fn upsert_scim_device(&self, device: &ScimDeviceRecord) -> QidResult<()> {
        self.write_scim_device(device, false).await
    }

    async fn get_scim_device(&self, id: &str) -> QidResult<Option<ScimDeviceRecord>> {
        let row: Option<ScimDeviceRow> = sqlx::query_as("SELECT * FROM scim_devices WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_scim_devices(&self, realm_id: &RealmId) -> QidResult<Vec<ScimDeviceRecord>> {
        let rows: Vec<ScimDeviceRow> =
            sqlx::query_as("SELECT * FROM scim_devices WHERE realm_id = $1 ORDER BY id ASC")
                .bind(realm_id.as_str())
                .fetch_all(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_scim_devices_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimDeviceRecord>)> {
        self.scim_page::<ScimDeviceRow, _>(
            ("scim_devices", "id ASC"),
            None,
            realm_id,
            offset,
            limit,
        )
        .await
    }

    async fn delete_scim_device(&self, id: &str, realm: Option<&str>) -> QidResult<bool> {
        let result = sqlx::query(
            "DELETE FROM scim_devices WHERE id = $1 AND realm_id = COALESCE($2, realm_id)",
        )
        .bind(id)
        .bind(realm)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn mutate_scim_device(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimDeviceRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimDeviceRecord>>> {
        let (tx, current) = self
            .lock_scim_row::<ScimDeviceRow>(
                "SELECT * FROM scim_devices WHERE id = $1",
                "SELECT * FROM scim_devices WHERE id = $1 FOR UPDATE",
                id,
            )
            .await?;
        finish_aux_mutation(
            tx,
            current.map(ScimDeviceRecord::from),
            mutation,
            update_scim_device_query,
            "DELETE FROM scim_devices WHERE id = $1",
        )
        .await
    }

    async fn create_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        self.write_scim_event_subscription(subscription, true).await
    }

    async fn upsert_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
    ) -> QidResult<()> {
        self.write_scim_event_subscription(subscription, false)
            .await
    }

    async fn get_scim_event_subscription(
        &self,
        id: &str,
    ) -> QidResult<Option<ScimEventSubscriptionRecord>> {
        let row: Option<ScimEventSubscriptionRow> =
            sqlx::query_as("SELECT * FROM scim_event_subscriptions WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_scim_event_subscriptions(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<ScimEventSubscriptionRecord>> {
        let rows: Vec<ScimEventSubscriptionRow> = sqlx::query_as(
            "SELECT * FROM scim_event_subscriptions WHERE realm_id = $1 ORDER BY id ASC",
        )
        .bind(realm_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn list_scim_event_subscriptions_page(
        &self,
        realm_id: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<ScimEventSubscriptionRecord>)> {
        self.scim_page::<ScimEventSubscriptionRow, _>(
            ("scim_event_subscriptions", "id ASC"),
            None,
            realm_id,
            offset,
            limit,
        )
        .await
    }

    async fn delete_scim_event_subscription(
        &self,
        id: &str,
        realm: Option<&str>,
    ) -> QidResult<bool> {
        let result = sqlx::query(
            "DELETE FROM scim_event_subscriptions WHERE id = $1 AND realm_id = COALESCE($2, realm_id)",
        )
        .bind(id)
        .bind(realm)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn mutate_scim_event_subscription(
        &self,
        id: &str,
        mutation: ScimMutator<'_, ScimEventSubscriptionRecord>,
    ) -> QidResult<Option<ScimMutationResult<ScimEventSubscriptionRecord>>> {
        let (tx, current) = self
            .lock_scim_row::<ScimEventSubscriptionRow>(
                "SELECT * FROM scim_event_subscriptions WHERE id = $1",
                "SELECT * FROM scim_event_subscriptions WHERE id = $1 FOR UPDATE",
                id,
            )
            .await?;
        finish_aux_mutation(
            tx,
            current.map(ScimEventSubscriptionRecord::from),
            mutation,
            update_scim_event_subscription_query,
            "DELETE FROM scim_event_subscriptions WHERE id = $1",
        )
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
        if let Some(ScimResourceFilter::ExternalId(external_id)) = filter {
            return self
                .query_scim_external_id_page(realm_id, sort, external_id, offset, None, limit)
                .await;
        }
        if let Some(ScimResourceFilter::ResourceType(resource_type)) = filter {
            return self
                .query_scim_resource_type_page(realm_id, sort, resource_type, offset, None, limit)
                .await;
        }
        let id_filter = match filter {
            Some(ScimResourceFilter::Id(id)) => Some(id.as_str()),
            _ => None,
        };
        // One snapshot transaction is the same-view snapshot: the filtered
        // COUNT and the bounded page read the same snapshot, and only the
        // requested page rows are fetched with database-bounded LIMIT/OFFSET.
        // SQLite uses a single read transaction snapshot; PostgreSQL uses
        // REPEATABLE READ READ ONLY.
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let realm = realm_id.as_str();
        let id_collation = self.scim_id_collation();
        if sort == ScimResourceSort::Id {
            // Global ID-ascending order with resource type rank as the
            // deterministic tie-break. The database orders the UNION ALL by
            // (id, resource_type_rank); rows are then loaded only for the
            // returned page, never as complete SQL collections or per-type
            // local pages treated as globally ordered.
            let total: i64 = if let Some(target) = id_filter {
                let (count,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM (SELECT id FROM scim_users WHERE realm_id = $1 AND id = $2 UNION ALL SELECT id FROM scim_groups WHERE realm_id = $3 AND id = $4 UNION ALL SELECT id FROM scim_devices WHERE realm_id = $5 AND id = $6 UNION ALL SELECT id FROM scim_event_subscriptions WHERE realm_id = $7 AND id = $8)",
                )
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
                count
            } else {
                let (count,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM (SELECT id FROM scim_users WHERE realm_id = $1 UNION ALL SELECT id FROM scim_groups WHERE realm_id = $2 UNION ALL SELECT id FROM scim_devices WHERE realm_id = $3 UNION ALL SELECT id FROM scim_event_subscriptions WHERE realm_id = $4)",
                )
                .bind(realm)
                .bind(realm)
                .bind(realm)
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
                count
            };
            let total = total.max(0) as usize;
            if limit == 0 || offset >= total {
                tx.commit().await.map_err(storage_to_qid_error)?;
                return Ok((total, Vec::new()));
            }
            let keys: Vec<(String, i64)> = if let Some(target) = id_filter {
                sqlx::query_as(AssertSqlSafe(format!(
                    "SELECT id, resource_type_rank FROM (SELECT id AS id, 0 AS resource_type_rank FROM scim_users WHERE realm_id = $1 AND id = $2 UNION ALL SELECT id, 1 FROM scim_groups WHERE realm_id = $3 AND id = $4 UNION ALL SELECT id, 2 FROM scim_devices WHERE realm_id = $5 AND id = $6 UNION ALL SELECT id, 3 FROM scim_event_subscriptions WHERE realm_id = $7 AND id = $8) ORDER BY id COLLATE {id_collation} ASC, resource_type_rank ASC LIMIT $9 OFFSET $10",
                )))
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .bind(realm)
                .bind(target)
                .bind(page_bound(limit))
                .bind(page_bound(offset))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
            } else {
                sqlx::query_as(AssertSqlSafe(format!(
                    "SELECT id, resource_type_rank FROM (SELECT id AS id, 0 AS resource_type_rank FROM scim_users WHERE realm_id = $1 UNION ALL SELECT id, 1 FROM scim_groups WHERE realm_id = $2 UNION ALL SELECT id, 2 FROM scim_devices WHERE realm_id = $3 UNION ALL SELECT id, 3 FROM scim_event_subscriptions WHERE realm_id = $4) ORDER BY id COLLATE {id_collation} ASC, resource_type_rank ASC LIMIT $5 OFFSET $6",
                )))
                .bind(realm)
                .bind(realm)
                .bind(realm)
                .bind(realm)
                .bind(page_bound(limit))
                .bind(page_bound(offset))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
            };
            let page = scim_resources_for_keys(&mut tx, realm, keys).await?;
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, page));
        }
        // Default resource-type-then-ID order with optional exact `id eq`
        // filtering. Every COUNT and every page segment is database-bounded
        // with LIMIT/OFFSET and reads the same snapshot.
        let (user_total,): (i64,) = if let Some(target) = id_filter {
            sqlx::query_as("SELECT COUNT(*) FROM scim_users WHERE realm_id = $1 AND id = $2")
                .bind(realm)
                .bind(target)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as("SELECT COUNT(*) FROM scim_users WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        };
        let (group_total,): (i64,) = if let Some(target) = id_filter {
            sqlx::query_as("SELECT COUNT(*) FROM scim_groups WHERE realm_id = $1 AND id = $2")
                .bind(realm)
                .bind(target)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as("SELECT COUNT(*) FROM scim_groups WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        };
        let (device_total,): (i64,) = if let Some(target) = id_filter {
            sqlx::query_as("SELECT COUNT(*) FROM scim_devices WHERE realm_id = $1 AND id = $2")
                .bind(realm)
                .bind(target)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as("SELECT COUNT(*) FROM scim_devices WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        };
        let (subscription_total,): (i64,) = if let Some(target) = id_filter {
            sqlx::query_as(
                "SELECT COUNT(*) FROM scim_event_subscriptions WHERE realm_id = $1 AND id = $2",
            )
            .bind(realm)
            .bind(target)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage_to_qid_error)?
        } else {
            sqlx::query_as("SELECT COUNT(*) FROM scim_event_subscriptions WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
        };
        let user_total = user_total.max(0) as usize;
        let group_total = group_total.max(0) as usize;
        let device_total = device_total.max(0) as usize;
        let subscription_total = subscription_total.max(0) as usize;
        let total = user_total
            .saturating_add(group_total)
            .saturating_add(device_total)
            .saturating_add(subscription_total);
        if limit == 0 || offset >= total {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }
        #[cfg(test)]
        scim_page_after_count_gate().await;
        let mut remaining_offset = offset;
        let mut remaining_limit = limit;
        let mut page = Vec::new();
        if remaining_limit > 0 {
            if remaining_offset < user_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (user_total - local_offset).min(remaining_limit);
                let rows: Vec<ScimUserRow> = if let Some(target) = id_filter {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_users WHERE realm_id = $1 AND id = $2 ORDER BY id COLLATE {id_collation} ASC LIMIT $3 OFFSET $4"
                    )))
                    .bind(realm)
                    .bind(target)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                } else {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_users WHERE realm_id = $1 ORDER BY id COLLATE {id_collation} ASC LIMIT $2 OFFSET $3"
                    )))
                    .bind(realm)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                };
                remaining_limit -= local_limit;
                page.extend(rows.into_iter().map(|row| ScimResource::User(row.into())));
            } else {
                remaining_offset -= user_total;
            }
        }
        if remaining_limit > 0 {
            if remaining_offset < group_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (group_total - local_offset).min(remaining_limit);
                let rows: Vec<ScimGroupRow> = if let Some(target) = id_filter {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_groups WHERE realm_id = $1 AND id = $2 ORDER BY id COLLATE {id_collation} ASC LIMIT $3 OFFSET $4"
                    )))
                    .bind(realm)
                    .bind(target)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                } else {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_groups WHERE realm_id = $1 ORDER BY id COLLATE {id_collation} ASC LIMIT $2 OFFSET $3"
                    )))
                    .bind(realm)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                };
                remaining_limit -= local_limit;
                page.extend(rows.into_iter().map(|row| ScimResource::Group(row.into())));
            } else {
                remaining_offset -= group_total;
            }
        }
        if remaining_limit > 0 {
            if remaining_offset < device_total {
                let local_offset = remaining_offset;
                remaining_offset = 0;
                let local_limit = (device_total - local_offset).min(remaining_limit);
                let rows: Vec<ScimDeviceRow> = if let Some(target) = id_filter {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_devices WHERE realm_id = $1 AND id = $2 ORDER BY id COLLATE {id_collation} ASC LIMIT $3 OFFSET $4"
                    )))
                    .bind(realm)
                    .bind(target)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                } else {
                    sqlx::query_as(AssertSqlSafe(format!(
                        "SELECT * FROM scim_devices WHERE realm_id = $1 ORDER BY id COLLATE {id_collation} ASC LIMIT $2 OFFSET $3"
                    )))
                    .bind(realm)
                    .bind(page_bound(local_limit))
                    .bind(page_bound(local_offset))
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(storage_to_qid_error)?
                };
                remaining_limit -= local_limit;
                page.extend(rows.into_iter().map(|row| ScimResource::Device(row.into())));
            } else {
                remaining_offset -= device_total;
            }
        }
        if remaining_limit > 0 && remaining_offset < subscription_total {
            let local_offset = remaining_offset;
            let local_limit = (subscription_total - local_offset).min(remaining_limit);
            let rows: Vec<ScimEventSubscriptionRow> = if let Some(target) = id_filter {
                sqlx::query_as(AssertSqlSafe(format!(
                    "SELECT * FROM scim_event_subscriptions WHERE realm_id = $1 AND id = $2 ORDER BY id COLLATE {id_collation} ASC LIMIT $3 OFFSET $4"
                )))
                .bind(realm)
                .bind(target)
                .bind(page_bound(local_limit))
                .bind(page_bound(local_offset))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
            } else {
                sqlx::query_as(AssertSqlSafe(format!(
                    "SELECT * FROM scim_event_subscriptions WHERE realm_id = $1 ORDER BY id COLLATE {id_collation} ASC LIMIT $2 OFFSET $3"
                )))
                .bind(realm)
                .bind(page_bound(local_limit))
                .bind(page_bound(local_offset))
                .fetch_all(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?
            };
            page.extend(
                rows.into_iter()
                    .map(|row| ScimResource::EventSubscription(row.into())),
            );
        }
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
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
        if let Some(ScimResourceFilter::ExternalId(external_id)) = filter {
            return self
                .query_scim_external_id_page(realm_id, sort, external_id, 0, Some(after), limit)
                .await;
        }
        if let Some(ScimResourceFilter::ResourceType(resource_type)) = filter {
            return self
                .query_scim_resource_type_page(realm_id, sort, resource_type, 0, Some(after), limit)
                .await;
        }
        if let Some(ScimResourceFilter::Id(_)) = filter {
            // Exact ID filters can match no more than four resources; fetch
            // that fixed-size set and apply the same cursor tuple locally.
            let (total, resources) = self
                .query_scim_resources_page(realm_id, sort, filter, 0, 4)
                .await?;
            let page = resources
                .into_iter()
                .filter(|resource| {
                    scim_resource_key_after(
                        resource.id(),
                        resource.resource_type_rank(),
                        sort,
                        after,
                    )
                })
                .take(limit)
                .collect();
            return Ok((total, page));
        }

        // Count and cursor page share one read snapshot; the seek query loads
        // only the requested keys plus the caller's bounded lookahead row.
        let mut tx = self
            .pool
            .begin_with(match self.database_kind {
                SqlDatabaseKind::Sqlite => "BEGIN",
                SqlDatabaseKind::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            })
            .await
            .map_err(storage_to_qid_error)?;
        let realm = realm_id.as_str();
        let (user_total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_users WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        let (group_total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_groups WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        let (device_total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_devices WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        let (subscription_total,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM scim_event_subscriptions WHERE realm_id = $1")
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
        let total = [user_total, group_total, device_total, subscription_total]
            .into_iter()
            .map(|count| count.max(0) as usize)
            .fold(0usize, usize::saturating_add);
        if limit == 0 {
            tx.commit().await.map_err(storage_to_qid_error)?;
            return Ok((total, Vec::new()));
        }

        let id_collation = self.scim_id_collation();
        let sources = [
            ("scim_users", 0u8),
            ("scim_groups", 1),
            ("scim_devices", 2),
            ("scim_event_subscriptions", 3),
        ];
        let mut selects = Vec::with_capacity(sources.len());
        for (table, rank) in sources {
            let condition = match sort {
                ScimResourceSort::TypeThenId if rank < after.type_rank => continue,
                ScimResourceSort::TypeThenId if rank == after.type_rank => {
                    format!(" AND id COLLATE {id_collation} > $2 COLLATE {id_collation}")
                }
                ScimResourceSort::TypeThenId => String::new(),
                ScimResourceSort::Id if rank > after.type_rank => {
                    format!(" AND id COLLATE {id_collation} >= $2 COLLATE {id_collation}")
                }
                ScimResourceSort::Id => {
                    format!(" AND id COLLATE {id_collation} > $2 COLLATE {id_collation}")
                }
            };
            selects.push(format!(
                "SELECT id, {rank} AS resource_type_rank FROM {table} WHERE realm_id = $1{condition}"
            ));
        }
        let order_by = match sort {
            ScimResourceSort::TypeThenId => {
                format!("resource_type_rank ASC, id COLLATE {id_collation} ASC")
            }
            ScimResourceSort::Id => {
                format!("id COLLATE {id_collation} ASC, resource_type_rank ASC")
            }
        };
        let keys: Vec<(String, i64)> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT id, resource_type_rank FROM ({}) ORDER BY {order_by} LIMIT $3",
            selects.join(" UNION ALL "),
        )))
        .bind(realm)
        .bind(&after.id)
        .bind(page_bound(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        let page = scim_resources_for_keys(&mut tx, realm, keys).await?;
        tx.commit().await.map_err(storage_to_qid_error)?;
        Ok((total, page))
    }
}

// Share each resource's INSERT and bindings without giving creates an update action.
macro_rules! scim_aux_insert_sql {
    ($create_only:expr, $insert:literal, $update:literal $(,)?) => {
        if $create_only {
            concat!($insert, " ON CONFLICT(id) DO NOTHING")
        } else {
            concat!($insert, " ON CONFLICT(id) DO UPDATE SET ", $update)
        }
    };
}

impl SqlRepository {
    async fn write_scim_device(
        &self,
        device: &ScimDeviceRecord,
        create_only: bool,
    ) -> QidResult<()> {
        let result = sqlx::query(scim_aux_insert_sql!(
            create_only,
            "INSERT INTO scim_devices (id, realm_id, active, external_id, display_name, mud_url, manufacturer, model, os, os_version, last_seen) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            "active = excluded.active, external_id = excluded.external_id, display_name = excluded.display_name, mud_url = excluded.mud_url, manufacturer = excluded.manufacturer, model = excluded.model, os = excluded.os, os_version = excluded.os_version, last_seen = excluded.last_seen WHERE scim_devices.realm_id = excluded.realm_id",
        ))
        .bind(&device.id)
        .bind(&device.realm_id)
        .bind(if device.active { 1_i64 } else { 0_i64 })
        .bind(&device.external_id)
        .bind(&device.display_name)
        .bind(&device.mud_url)
        .bind(&device.manufacturer)
        .bind(&device.model)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(device.last_seen.map(|value| value as i64))
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            if create_only {
                "SCIM device ID already exists"
            } else {
                "SCIM device ID belongs to another realm"
            }
            .to_string()
        })
    }

    async fn write_scim_event_subscription(
        &self,
        subscription: &ScimEventSubscriptionRecord,
        create_only: bool,
    ) -> QidResult<()> {
        let result = sqlx::query(scim_aux_insert_sql!(
            create_only,
            "INSERT INTO scim_event_subscriptions (id, realm_id, callback_url, event_types_json, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
            "callback_url = excluded.callback_url, event_types_json = excluded.event_types_json, enabled = excluded.enabled WHERE scim_event_subscriptions.realm_id = excluded.realm_id",
        ))
        .bind(&subscription.id)
        .bind(&subscription.realm_id)
        .bind(&subscription.callback_url)
        .bind(serde_json::to_string(&subscription.event_types).unwrap_or_default())
        .bind(subscription.enabled as i64)
        .bind(subscription.created_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            if create_only {
                "SCIM event subscription ID already exists"
            } else {
                "SCIM event subscription ID belongs to another realm"
            }
            .to_string()
        })
    }

    /// Lock before reading; Transaction's Drop rolls back early returns,
    /// callback/conversion/query errors, panics and cancellation.
    async fn lock_scim_row<T>(
        &self,
        sqlite_sql: &'static str,
        postgres_sql: &'static str,
        id: &str,
    ) -> QidResult<(sqlx::Transaction<'_, sqlx::Any>, Option<T>)>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::any::AnyRow> + Send + Unpin,
    {
        let mut tx = self.begin_write("BEGIN").await?;
        let current = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => sqlite_sql,
            SqlDatabaseKind::Postgres => postgres_sql,
        })
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        Ok((tx, current))
    }
}

type AuxUpdateQuery<'a> = sqlx::query::Query<'a, sqlx::Any, sqlx::any::AnyArguments>;

fn update_scim_device_query(device: &ScimDeviceRecord) -> AuxUpdateQuery<'_> {
    sqlx::query("UPDATE scim_devices SET active = $2, external_id = $3, display_name = $4, mud_url = $5, manufacturer = $6, model = $7, os = $8, os_version = $9, last_seen = $10 WHERE id = $1")
        .bind(&device.id)
        .bind(if device.active { 1_i64 } else { 0_i64 })
        .bind(&device.external_id)
        .bind(&device.display_name)
        .bind(&device.mud_url)
        .bind(&device.manufacturer)
        .bind(&device.model)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(device.last_seen.map(|value| value as i64))
}

fn update_scim_event_subscription_query(sub: &ScimEventSubscriptionRecord) -> AuxUpdateQuery<'_> {
    sqlx::query("UPDATE scim_event_subscriptions SET callback_url = $2, event_types_json = $3, enabled = $4 WHERE id = $1")
        .bind(&sub.id)
        .bind(&sub.callback_url)
        .bind(serde_json::to_string(&sub.event_types).unwrap_or_default())
        .bind(sub.enabled as i64)
}

async fn finish_aux_mutation<T: AuxScimRow>(
    mut tx: sqlx::Transaction<'_, sqlx::Any>,
    current: Option<T>,
    mutation: ScimMutator<'_, T>,
    update: fn(&T) -> AuxUpdateQuery<'_>,
    delete_sql: &'static str,
) -> QidResult<Option<ScimMutationResult<T>>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let (resource, changed) = match mutation(&current)? {
        ScimMutation::Reject => return Ok(None),
        ScimMutation::Unchanged => (current, false),
        ScimMutation::Replace(replacement) => {
            current.validate_replacement(&replacement)?;
            update(&replacement)
                .execute(&mut *tx)
                .await
                .map_err(storage_to_qid_error)?;
            (replacement, true)
        }
        ScimMutation::Delete => {
            delete_scim_row(&mut *tx, delete_sql, current.identity().0).await?;
            (current, true)
        }
    };
    tx.commit().await.map_err(storage_to_qid_error)?;
    Ok(Some(ScimMutationResult { resource, changed }))
}

async fn delete_scim_row<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Any>,
    sql: &'static str,
    id: &str,
) -> QidResult<()> {
    sqlx::query(sql)
        .bind(id)
        .execute(executor)
        .await
        .map_err(storage_to_qid_error)?;
    Ok(())
}

#[cfg(test)]
#[path = "scim_tests.rs"]
mod deprovisioned_timestamp_tests;

#[cfg(test)]
mod tests;
