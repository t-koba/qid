//! SQL-side SCIM filter compilation and maintained query projections.

use super::{
    AnyConnection, AssertSqlSafe, QidResult, RealmId, SqlDatabaseKind, SqlRepository,
    enterprise_key_column, storage_to_qid_error,
};
use crate::{
    ScimCustomFilter, ScimGroupAttribute, ScimGroupFilter, ScimListFilter, ScimSubstring,
    ScimUserAttribute, ScimUserFilter,
    scim_filter::{
        caseless_equality_key, complex_values, filter_keys, numeric_bounds, string_key,
        substring_keys, value_shape,
    },
};
use sqlx::{Arguments, any::AnyArguments};
use std::{collections::BTreeSet, fmt::Write};

pub(super) enum FilterValue {
    Text(String),
    Bytes(Vec<u8>),
    Bool(bool),
}

#[derive(Default)]
pub(super) struct FilterArguments(pub(super) Vec<FilterValue>);

impl FilterArguments {
    fn push(&mut self, value: FilterValue) -> usize {
        self.0.push(value);
        // $1 always binds the realm.
        self.0.len() + 1
    }

    fn text(&mut self, value: impl Into<String>) -> usize {
        self.push(FilterValue::Text(value.into()))
    }

    pub(super) fn bind(&self, realm: &RealmId) -> QidResult<AnyArguments> {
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

pub(super) fn scim_filter<F>(
    filter: &ScimListFilter<F>,
    predicate: impl Fn(&F, &mut FilterArguments) -> String,
) -> (String, FilterArguments) {
    let mut sql = String::new();
    let mut args = FilterArguments::default();
    write_filter(&mut sql, filter, &mut |atom| predicate(atom, &mut args));
    (sql, args)
}

#[derive(Clone, Copy)]
pub(super) enum CustomProjection {
    Equality,
    NumericBounds,
    SubstringKeys,
}

impl CustomProjection {
    pub(super) fn column(self) -> &'static str {
        match self {
            Self::Equality => "custom_filter_keys_json",
            Self::NumericBounds => "custom_numeric_bounds_json",
            Self::SubstringKeys => "custom_substring_keys_json",
        }
    }

    pub(super) fn encode(self, attributes: &qid_core::models::ScimCustomAttributes) -> String {
        match self {
            Self::Equality => filter_keys(attributes),
            Self::NumericBounds => numeric_bounds(attributes),
            Self::SubstringKeys => substring_keys(attributes),
        }
    }
}

/// Identifiers of one multi-valued string projection (all compile-time constants).
pub(super) struct ComplexValueIndex {
    pub(super) resource: &'static str,
    pub(super) json: &'static str,
    pub(super) indexed: &'static str,
    pub(super) table: &'static str,
    pub(super) id: &'static str,
    pub(super) key: &'static str,
}

impl ComplexValueIndex {
    pub(super) const EMAILS: Self = Self {
        resource: "scim_users",
        json: "emails_json",
        indexed: "emails_indexed",
        table: "scim_user_email_values",
        id: "user_id",
        key: "email_key",
    };
    pub(super) const MEMBERS: Self = Self {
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

    pub(super) async fn insert(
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

    pub(super) async fn mark_indexed(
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
    pub(super) async fn update(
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
    pub(super) fn scim_exact_predicate(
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
        let collation = self.id_collation();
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

    pub(super) fn scim_user_predicate(
        &self,
        filter: &ScimUserFilter,
        args: &mut FilterArguments,
    ) -> String {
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

    pub(super) fn scim_group_predicate(
        &self,
        filter: &ScimGroupFilter,
        args: &mut FilterArguments,
    ) -> String {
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
