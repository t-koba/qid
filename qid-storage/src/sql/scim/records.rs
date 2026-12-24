use super::*;

pub(super) fn scim_id_batch_statement(table: &'static str, id_count: usize) -> String {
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

pub(super) fn decode_resource(row: sqlx::any::AnyRow, rank: u8) -> sqlx::Result<ScimResource> {
    use sqlx::FromRow;
    Ok(match rank {
        0 => ScimResource::User(ScimUserRow::from_row(&row)?.into()),
        1 => ScimResource::Group(ScimGroupRow::from_row(&row)?.into()),
        2 => ScimResource::Device(ScimDeviceRow::from_row(&row)?.into()),
        _ => ScimResource::EventSubscription(ScimEventSubscriptionRow::from_row(&row)?.into()),
    })
}

pub(super) async fn scim_resources_for_keys(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    realm: &str,
    keys: Vec<(String, i64)>,
) -> QidResult<Vec<ScimResource>> {
    let mut page = vec![None; keys.len()];
    // IDs are unique only within a type; SQL IN does not preserve page order.
    for (table, rank) in RESOURCE_SOURCES {
        let positions: HashMap<_, _> = keys
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| *r == i64::from(rank))
            .map(|(index, (id, _))| (id.as_str(), index))
            .collect();
        let ids: Vec<_> = positions.keys().copied().collect();
        for batch in ids.chunks(SCIM_RESOURCE_ID_BATCH_SIZE) {
            let mut query =
                sqlx::query(AssertSqlSafe(scim_id_batch_statement(table, batch.len()))).bind(realm);
            for &id in batch {
                query = query.bind(id);
            }
            for resource in query
                .try_map(|row| decode_resource(row, rank))
                .fetch_all(&mut **tx)
                .await
                .map_err(storage_to_qid_error)?
            {
                if let Some(&index) = positions.get(resource.id()) {
                    page[index] = Some(resource);
                }
            }
        }
    }
    page.into_iter()
        .collect::<Option<_>>()
        .ok_or_else(|| QidError::Internal {
            message: "SCIM row disappeared from same-view page query".into(),
        })
}

pub(super) const RESOURCE_SOURCES: [(&str, u8); 4] = [
    ("scim_users", 0),
    ("scim_groups", 1),
    ("scim_devices", 2),
    ("scim_event_subscriptions", 3),
];

pub(super) async fn scim_resource_counts(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    realm: &str,
) -> QidResult<(usize, [usize; RESOURCE_SOURCES.len()])> {
    let columns = RESOURCE_SOURCES
        .map(|(table, _)| format!("(SELECT COUNT(*) FROM {table} WHERE realm_id = $1)"));
    let (users, groups, devices, subscriptions): (i64, i64, i64, i64) =
        sqlx::query_as(AssertSqlSafe(format!("SELECT {}", columns.join(", "))))
            .bind(realm)
            .fetch_one(&mut **tx)
            .await
            .map_err(storage_to_qid_error)?;
    let counts = [users, groups, devices, subscriptions].map(|count| count.max(0) as usize);
    Ok((counts.into_iter().fold(0, usize::saturating_add), counts))
}

pub(super) fn resource_condition(
    sort: ScimResourceSort,
    rank: u8,
    after: Option<&ScimResourceCursor>,
    collation: &str,
    param: usize,
) -> Option<String> {
    use std::ops::Bound::*;
    let op = match (
        sort == ScimResourceSort::IdDescending,
        sort.seek(rank, after)?,
    ) {
        (_, Unbounded) => return Some(String::new()),
        (true, Included(_)) => "<=",
        (true, Excluded(_)) => "<",
        (false, Included(_)) => ">=",
        (false, Excluded(_)) => ">",
    };
    Some(format!(
        " AND id COLLATE {collation} {op} ${param} COLLATE {collation}"
    ))
}

// User/group row updates can violate only the realm-scoped name constraint;
// auxiliary indexes are updated separately and keep their own storage errors.
pub(super) fn scim_identity_mutation_error(error: sqlx::Error) -> QidError {
    unique_violation_to_qid_error(error, || QidError::UniqueViolation {
        message: crate::domain::conflict::scim_identity(),
    })
}
pub(super) fn enterprise_key_column(attribute: ScimEnterpriseAttribute) -> &'static str {
    use ScimEnterpriseAttribute::*;
    match attribute {
        Department => "department_filter_key",
        EmployeeNumber => "employee_number_filter_key",
        CostCenter => "cost_center_filter_key",
        Organization => "organization_filter_key",
        Division => "division_filter_key",
    }
}

// The SQL callers append these bindings in this order, in the same statement
// as they persist (or backfill) the source values.

pub(super) fn bind_scim_user_name_and_enterprise_keys<'q>(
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

pub(super) fn encode_custom_attributes(user: &ScimUser) -> QidResult<String> {
    serde_json::to_string(&user.custom_attributes).map_err(|_| QidError::Internal {
        message: "SCIM custom attribute serialization failed".into(),
    })
}

pub(super) fn sqlite_deprovisioned_at(value: Option<u64>) -> QidResult<Option<i64>> {
    value
        .map(|value| {
            i64::try_from(value).map_err(|_| QidError::BadRequest {
                message: "deprovisioned_at exceeds the supported SQL timestamp range".to_string(),
            })
        })
        .transpose()
}

#[derive(sqlx::FromRow)]
pub(super) struct ScimDeviceRow {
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

struct StoredStrings(Vec<String>);

impl TryFrom<String> for StoredStrings {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct ScimEventSubscriptionRow {
    id: String,
    realm_id: String,
    callback_url: String,
    #[sqlx(try_from = "String")]
    event_types_json: StoredStrings,
    enabled: i64,
    created_at: i64,
}

impl From<ScimEventSubscriptionRow> for ScimEventSubscriptionRecord {
    fn from(row: ScimEventSubscriptionRow) -> Self {
        Self {
            id: row.id,
            realm_id: row.realm_id,
            callback_url: row.callback_url,
            event_types: row.event_types_json.0,
            enabled: row.enabled != 0,
            created_at: row.created_at as u64,
        }
    }
}

pub(super) async fn insert_scim_user(conn: &mut AnyConnection, user: &ScimUser) -> QidResult<()> {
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

pub(super) fn bind_scim_group_sort_keys<'q>(
    query: sqlx::query::Query<'q, sqlx::Any, AnyArguments>,
    display_name: &str,
    external_id: Option<&'q str>,
) -> sqlx::query::Query<'q, sqlx::Any, AnyArguments> {
    query
        .bind(caseless_sort_key(display_name))
        .bind(external_id.map(str::as_bytes))
}

pub(super) async fn insert_scim_group(
    conn: &mut AnyConnection,
    group: &ScimGroup,
) -> QidResult<()> {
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
