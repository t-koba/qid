//! RFC 7644 §3.7: only successful creates publish permanent IDs, and only
//! operations in this batch and realm may look them up.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::{
    BulkOperation, WriteError, apply_bulk_operation, bulk_error, bulk_success, bulk_write_error,
    create_group_record, create_user_record, delete_group_record, delete_user_record,
    normalize_bulk_path, replace_group_record, replace_user_record, user_response, user_version,
};
use crate::{
    ENTERPRISE_USER_SCHEMA,
    inbound::{
        CreateGroup, CreateUser,
        complex::{validate_enterprise, validate_group_complex, validate_user_complex},
        custom::Projection,
        write::Condition,
    },
    response::{scim_group, scim_group_version},
};
use qid_core::{
    error::QidError,
    models::{ScimGroup, ScimUser},
    state::SharedState,
};
use qid_storage::prelude::Repository;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Resource {
    User,
    Group,
}

impl Resource {
    fn of_path(path: &str) -> Option<(Self, Option<&str>)> {
        match path {
            "/Users" | "Users" => Some((Self::User, None)),
            "/Groups" | "Groups" => Some((Self::Group, None)),
            _ => path
                .strip_prefix("/Users/")
                .map(|id| (Self::User, Some(id)))
                .or_else(|| {
                    path.strip_prefix("/Groups/")
                        .map(|id| (Self::Group, Some(id)))
                }),
        }
    }

    fn collection(self) -> &'static str {
        match self {
            Self::User => "/Users",
            Self::Group => "/Groups",
        }
    }
}

// Visit exactly the writable resource-reference fields, not free text or
// custom attributes. Use the normal dispatcher to validate the actual write.
fn visit_references<'a>(
    op: &mut BulkOperation,
    mut lookup: impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    let (path, query) = normalize_bulk_path(&op.path);
    let Some((resource, target)) = Resource::of_path(&path) else {
        return;
    };
    let method = op.method.to_ascii_uppercase();
    if matches!(method.as_str(), "PUT" | "PATCH" | "DELETE")
        && let Some(alias) = target.and_then(|id| id.strip_prefix("bulkId:"))
        && let Some(id) = lookup(alias, Some(resource))
    {
        op.path = format!("{}/{id}", resource.collection());
        if let Some(query) = query {
            op.path.push('?');
            op.path.push_str(&query);
        }
    }
    let Some(data) = &mut op.data else { return };
    match (resource, method.as_str(), target) {
        (Resource::Group, "POST", None) | (Resource::Group, "PUT", Some(_)) => {
            for value in fields(data, "members") {
                if value.is_array() {
                    visit_members(value, &mut lookup);
                }
            }
        }
        (Resource::Group, "PATCH", Some(_)) => {
            for (path, value) in patch_values(data) {
                if path == "members" {
                    visit_members(value, &mut lookup);
                }
            }
        }
        (Resource::User, "POST", None) | (Resource::User, "PUT", Some(_)) => {
            for extension in fields(data, ENTERPRISE_USER_SCHEMA) {
                visit_manager(extension, &mut lookup);
            }
        }
        (Resource::User, "PATCH", Some(_)) => {
            for (path, value) in patch_values(data) {
                if path.is_empty() {
                    for extension in fields(value, ENTERPRISE_USER_SCHEMA) {
                        visit_manager(extension, &mut lookup);
                    }
                    for extension in fields(value, "enterprise") {
                        visit_manager(extension, &mut lookup);
                    }
                } else if matches!(path.as_str(), ENTERPRISE_USER_SCHEMA | "enterprise") {
                    visit_manager(value, &mut lookup);
                } else if let Some(attribute) = path
                    .strip_prefix(ENTERPRISE_USER_SCHEMA)
                    .and_then(|tail| tail.strip_prefix(':'))
                    .or_else(|| path.strip_prefix("enterprise."))
                {
                    if attribute.eq_ignore_ascii_case("manager") {
                        manager_fields(value, &mut lookup);
                    } else if attribute.eq_ignore_ascii_case("manager.value") {
                        substitute(value, Some(Resource::User), false, &mut lookup);
                    } else if attribute.eq_ignore_ascii_case("manager.$ref") {
                        substitute(value, Some(Resource::User), true, &mut lookup);
                    }
                }
            }
        }
        _ => {}
    }
}

fn fields<'a>(data: &'a mut Value, name: &'a str) -> impl Iterator<Item = &'a mut Value> {
    data.as_object_mut()
        .into_iter()
        .flatten()
        .filter_map(move |(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
}

fn patch_values(data: &mut Value) -> impl Iterator<Item = (String, &mut Value)> {
    fields(data, "Operations")
        .filter_map(Value::as_array_mut)
        .flatten()
        .filter_map(|operation| {
            let op = fields(operation, "op").next()?.as_str()?;
            if !op.eq_ignore_ascii_case("add") && !op.eq_ignore_ascii_case("replace") {
                return None;
            }
            let path = fields(operation, "path")
                .next()
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            Some((path, fields(operation, "value").next()?))
        })
}

fn visit_members<'a>(
    value: &mut Value,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    let members = match value {
        Value::Array(items) => items.as_mut_slice(),
        item => std::slice::from_mut(item),
    };
    for member in members {
        // A `type` label constrains the reference target; free text in
        // `display` is never resolved. An absent or unrecognized `type`
        // keeps the historical behavior of accepting either resource.
        let expected = member
            .as_object()
            .and_then(|object| {
                object
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case("type"))
                    .map(|(_, value)| value)
            })
            .and_then(Value::as_str)
            .and_then(|kind| {
                if kind.eq_ignore_ascii_case("User") {
                    Some(Resource::User)
                } else if kind.eq_ignore_ascii_case("Group") {
                    Some(Resource::Group)
                } else {
                    None
                }
            });
        for field in fields(member, "value") {
            substitute(field, expected, false, lookup);
        }
        // Group `$ref` stays unadvertised and rejected by validation, so a
        // `bulkId:` there can never be stored unresolved.
    }
}

fn visit_manager<'a>(
    extension: &mut Value,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    for manager in fields(extension, "manager") {
        manager_fields(manager, lookup);
    }
}

fn manager_fields<'a>(
    manager: &mut Value,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    for field in fields(manager, "value") {
        substitute(field, Some(Resource::User), false, lookup);
    }
    for field in fields(manager, "$ref") {
        substitute(field, Some(Resource::User), true, lookup);
    }
}

fn substitute<'a>(
    field: &mut Value,
    expected: Option<Resource>,
    uri: bool,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    if let Value::String(value) = field
        && let Some(alias) = value.strip_prefix("bulkId:")
        && let Some(id) = lookup(alias, expected)
    {
        *value = if uri {
            format!("/scim/v2/Users/{id}")
        } else {
            id.to_owned()
        };
    }
}

pub(super) async fn apply<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    mut operations: Vec<BulkOperation>,
    fail_on_errors: usize,
) -> Vec<Value> {
    let default_realm = crate::inbound::default_realm();
    let mut aliases = HashMap::new();
    let mut creates = vec![None; operations.len()];
    let mut realms = vec![context_realm.map(str::to_owned); operations.len()];
    for (i, op) in operations.iter().enumerate() {
        if op.method.eq_ignore_ascii_case("POST") {
            if let Some(alias) = &op.bulk_id {
                aliases
                    .entry(alias.clone())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(i));
            }
            if let Some((resource, None)) = Resource::of_path(&normalize_bulk_path(&op.path).0) {
                creates[i] = Some(resource);
            }
        }
        if realms[i].is_none() && (creates[i].is_some() || op.method.eq_ignore_ascii_case("PUT")) {
            let supplied = op
                .data
                .as_ref()
                .and_then(|data| data.get("realm"))
                .and_then(Value::as_str);
            // A conditional PUT without an explicit realm keeps the current
            // realm. When resolving references, the write must then match it.
            realms[i] = supplied
                .or_else(|| {
                    (creates[i].is_some() || op.version.is_none()).then_some(default_realm.as_str())
                })
                .map(str::to_owned);
        }
    }
    let mut errors = vec![None; operations.len()];
    let mut edges = vec![Vec::new(); operations.len()];
    for (i, op) in operations.iter_mut().enumerate() {
        if op.method.eq_ignore_ascii_case("POST")
            && let Some(alias) = &op.bulk_id
        {
            if alias.is_empty() {
                errors[i] = Some("bulkId must not be empty");
            } else if aliases[alias].is_none() {
                errors[i] = Some("duplicate bulkId");
            }
        }
        if errors[i].is_some() || (creates[i].is_some() && op.version.is_some()) {
            continue;
        }
        let mut realm = realms[i].clone();
        visit_references(op, |alias, expected| {
            let target = aliases.get(alias).copied().flatten().filter(|&target| {
                !alias.is_empty()
                    && creates[target]
                        .is_some_and(|resource| expected.is_none_or(|kind| kind == resource))
            });
            if let Some(target) = target
                && let Some(target_realm) = &realms[target]
                && realm.as_ref().is_none_or(|source| source == target_realm)
            {
                realm.get_or_insert_with(|| target_realm.clone());
                edges[i].push(target);
                return None;
            }
            errors[i].get_or_insert("bulkId reference does not identify a unique resource of the required type in this realm");
            None
        });
        realms[i] = realm;
        if errors[i].is_some() {
            edges[i].clear();
        }
    }

    let mut ids = vec![None; operations.len()];
    let mut results = vec![None; operations.len()];
    let mut operations: Vec<_> = operations.into_iter().map(Some).collect();
    let mut budget = if fail_on_errors == 0 {
        usize::MAX
    } else {
        fail_on_errors
    };
    // Only dependencies can move a write ahead of its request position.
    // Count failures in execution order, but send results in request order.
    for component in dependency_order(&edges) {
        if budget == 0 {
            break;
        }
        let i = component[0];
        if component.len() == 1 && !edges[i].contains(&i) {
            let Some(mut op) = operations[i].take() else {
                continue;
            };
            let result = if let Some(detail) = errors[i] {
                bulk_error(op.bulk_id, "400", detail)
            } else if !edges[i].is_empty() && !resolve(&mut op, &aliases, &ids) {
                bulk_error(
                    op.bulk_id,
                    "400",
                    "bulkId refers to a resource that was not created",
                )
            } else {
                // Without an authenticated context, only pin reference-bearing
                // operations, so ordinary Bulk realm handling is unchanged.
                let realm = if edges[i].is_empty() {
                    context_realm
                } else {
                    realms[i].as_deref()
                };
                apply_bulk_operation(state, realm, op).await
            };
            if result["status"] == "201" && creates[i].is_some() {
                ids[i] = result["response"]["id"].as_str().map(str::to_owned);
            }
            record(&mut results[i], &mut budget, result);
        } else {
            let cohort: HashSet<_> = component.iter().copied().collect();
            let batch = component
                .into_iter()
                .filter_map(|i| {
                    let op = operations[i].take()?;
                    let blocked =
                        !matches!(creates[i], Some(Resource::Group) | Some(Resource::User))
                            || edges[i]
                                .iter()
                                .any(|&target| !cohort.contains(&target) && ids[target].is_none());
                    Some((i, op, blocked))
                })
                .collect();
            let mut cycle = Cycle {
                aliases: &aliases,
                ids: &mut ids,
                results: &mut results,
                budget: &mut budget,
            };
            cycle.apply(state, context_realm, &creates, batch).await;
        }
    }
    results.into_iter().flatten().collect()
}

fn resolve(op: &mut BulkOperation, aliases: &Aliases, ids: &[Option<String>]) -> bool {
    let mut resolved = true;
    visit_references(op, |alias, _| {
        let id = lookup(aliases, ids, alias);
        resolved &= id.is_some();
        id
    });
    resolved
}

type Aliases = HashMap<String, Option<usize>>;

fn lookup<'a>(aliases: &Aliases, ids: &'a [Option<String>], alias: &str) -> Option<&'a str> {
    ids[aliases.get(alias).copied().flatten()?].as_deref()
}

fn record(slot: &mut Option<Value>, budget: &mut usize, result: Value) {
    if !result["status"]
        .as_str()
        .unwrap_or_default()
        .starts_with('2')
    {
        *budget -= 1;
    }
    *slot = Some(result);
}

// Iterative Kosaraju: walk prerequisites depth-first in request order, then
// group cycles on the reversed graph. A component is ready at its *last*
// finishing position, after every external prerequisite.
fn dependency_order(edges: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut reverse = vec![Vec::new(); edges.len()];
    for (source, targets) in edges.iter().enumerate() {
        for &target in targets {
            reverse[target].push(source);
        }
    }
    let mut seen = vec![false; edges.len()];
    let mut order = Vec::with_capacity(edges.len());
    let mut stack = Vec::new();
    for root in 0..edges.len() {
        if std::mem::replace(&mut seen[root], true) {
            continue;
        }
        stack.push((root, edges[root].iter()));
        while let Some((node, targets)) = stack.last_mut() {
            if let Some(&target) = targets.next() {
                if !std::mem::replace(&mut seen[target], true) {
                    stack.push((target, edges[target].iter()));
                }
            } else {
                order.push(*node);
                stack.pop();
            }
        }
    }
    seen.fill(false);
    let mut components = Vec::new();
    let mut stack = Vec::new();
    for root in order.into_iter().rev() {
        if std::mem::replace(&mut seen[root], true) {
            continue;
        }
        stack.push(root);
        let mut component = Vec::new();
        while let Some(node) = stack.pop() {
            component.push(node);
            for &source in &reverse[node] {
                if !std::mem::replace(&mut seen[source], true) {
                    stack.push(source);
                }
            }
        }
        component.sort_unstable();
        components.push(component);
    }
    components.reverse();
    components
}

// Cycle batches are bounded by `maxOperations` and tiny; the User variant is
// naturally larger than Group. Boxing would add indirection for no benefit.
#[allow(clippy::large_enum_variant)]
enum Prepared {
    Group(CreateGroup, Value),
    User(CreateUser, Value, Projection),
}

#[allow(clippy::large_enum_variant)]
enum Staged {
    Group {
        index: usize,
        alias: Option<String>,
        group: ScimGroup,
        members: Value,
    },
    User {
        index: usize,
        alias: Option<String>,
        user: ScimUser,
        manager: Value,
        projection: Projection,
    },
}

fn take_manager(enterprise: &mut Option<Value>) -> Option<Value> {
    let object = enterprise.as_mut()?.as_object_mut()?;
    let key = object
        .keys()
        .find(|key| key.eq_ignore_ascii_case("manager"))?
        .clone();
    object.remove(&key)
}

struct Cycle<'a> {
    aliases: &'a Aliases,
    ids: &'a mut [Option<String>],
    results: &'a mut [Option<Value>],
    budget: &'a mut usize,
}

impl Cycle<'_> {
    async fn apply<R: Repository>(
        &mut self,
        state: &SharedState<R>,
        context_realm: Option<&str>,
        creates: &[Option<Resource>],
        batch: Vec<(usize, BulkOperation, bool)>,
    ) {
        // Validate the whole cycle before staging any records.
        let prepared: Vec<_> = batch
            .into_iter()
            .map(|(i, op, blocked)| {
                let req =
                    if let Some(data) = op.data.filter(|_| !blocked) {
                        match creates[i] {
                            Some(Resource::Group) => crate::inbound::parse_create_group(data)
                                .and_then(|mut req| {
                                    if let Some(realm) = context_realm {
                                        req.realm = Some(realm.to_owned());
                                    }
                                    let mut members =
                                        req.members.take().ok_or_else(circular_conflict)?;
                                    validate_group_complex(Some(&mut members))?;
                                    Ok(Prepared::Group(req, members))
                                }),
                            Some(Resource::User) => crate::inbound::parse_create_user(data)
                                .and_then(|mut req| {
                                    if let Some(realm) = context_realm {
                                        req.realm = Some(realm.to_owned());
                                    }
                                    let manager = take_manager(&mut req.enterprise)
                                        .ok_or_else(circular_conflict)?;
                                    if !manager.is_object() {
                                        return Err(QidError::BadRequest {
                                            message: "manager must be an object".to_string(),
                                        });
                                    }
                                    validate_user_complex(req.name.as_mut(), req.emails.as_mut())?;
                                    validate_enterprise(req.enterprise.as_ref())?;
                                    let projection = Projection::for_write(&req.custom);
                                    Ok(Prepared::User(req, manager, projection))
                                }),
                            None => Err(circular_conflict()),
                        }
                    } else {
                        Err(circular_conflict())
                    };
                (i, op.bulk_id, req)
            })
            .collect();
        if prepared.iter().any(|(_, _, req)| req.is_err()) {
            for (i, alias, req) in prepared {
                self.error(i, alias, req.err().unwrap_or_else(circular_conflict).into());
            }
            return;
        }

        let mut staged: Vec<Staged> = Vec::new();
        let mut pending = prepared.into_iter();
        while let Some((i, alias, Ok(prepared))) = pending.next() {
            match prepared {
                Prepared::Group(req, members) => {
                    metrics::counter!("qid_scim_operations_total", "operation" => "create_group")
                        .increment(1);
                    match create_group_record(state, req).await {
                        Ok(group) => {
                            self.ids[i] = Some(group.id.clone());
                            staged.push(Staged::Group {
                                index: i,
                                alias,
                                group,
                                members,
                            });
                        }
                        Err(error) => {
                            self.error(i, alias, error.into());
                            self.discard_staged(state, staged).await;
                            for (i, alias, _) in pending {
                                self.error(i, alias, circular_conflict().into());
                            }
                            return;
                        }
                    }
                }
                Prepared::User(req, manager, projection) => {
                    metrics::counter!("qid_scim_operations_total", "operation" => "create_user")
                        .increment(1);
                    match create_user_record(state, req).await {
                        Ok(user) => {
                            self.ids[i] = Some(user.id.clone());
                            staged.push(Staged::User {
                                index: i,
                                alias,
                                user,
                                manager,
                                projection,
                            });
                        }
                        Err(error) => {
                            self.error(i, alias, error.into());
                            self.discard_staged(state, staged).await;
                            for (i, alias, _) in pending {
                                self.error(i, alias, circular_conflict().into());
                            }
                            return;
                        }
                    }
                }
            }
        }

        // All targets now exist, including self-references. Materialize the
        // resolved writes before clearing IDs for any failed finalization.
        let mut resolved = true;
        for item in &mut staged {
            match item {
                Staged::Group { members, .. } => {
                    visit_members(members, &mut |alias, _| {
                        let id = lookup(self.aliases, self.ids, alias);
                        resolved &= id.is_some();
                        id
                    });
                }
                Staged::User { manager, .. } => {
                    manager_fields(manager, &mut |alias, _| {
                        let id = lookup(self.aliases, self.ids, alias);
                        resolved &= id.is_some();
                        id
                    });
                }
            }
        }
        if !resolved {
            self.discard_staged(state, staged).await;
            return;
        }
        // Once one link is stored, every staged ID may be a target of an
        // earlier successful operation. Preserve the cohort on later write
        // failures rather than deleting a target and leaving a dangling link.
        let mut finalized_any = false;
        let mut queue: std::collections::VecDeque<Staged> = staged.into_iter().collect();
        while let Some(item) = queue.pop_front() {
            if *self.budget == 0 {
                let mut remaining = vec![item];
                remaining.extend(queue.drain(..));
                if finalized_any {
                    self.clear_staged_ids(&remaining);
                } else {
                    self.discard_staged(state, remaining).await;
                }
                return;
            }
            match item {
                Staged::Group {
                    index: i,
                    alias,
                    group,
                    members,
                } => {
                    let condition = stage_version(&group);
                    let group_id = group.id.clone();
                    let group_realm = group.realm_id.clone();
                    let req = CreateGroup {
                        external_id: group.external_id,
                        realm: Some(group_realm.clone()),
                        display_name: group.display_name,
                        members: Some(members),
                    };
                    match replace_group_record(
                        state,
                        &group_id,
                        req,
                        Some(condition.clone()),
                        Some(&group_realm),
                    )
                    .await
                    {
                        Ok(group) => {
                            record(
                                &mut self.results[i],
                                self.budget,
                                bulk_success(
                                    "POST".into(),
                                    alias,
                                    "201",
                                    Some(format!("/scim/v2/Groups/{}", group.id)),
                                    Some(scim_group(group)),
                                ),
                            );
                            finalized_any = true;
                        }
                        Err(error) => {
                            self.ids[i] = None;
                            let conflict = matches!(error.status_code(), 404 | 412);
                            if conflict {
                                self.error(i, alias, circular_conflict().into());
                            } else {
                                record(
                                    &mut self.results[i],
                                    self.budget,
                                    bulk_write_error(alias, error),
                                );
                            }
                            if conflict {
                                // A stale/missing stage may have been changed
                                // concurrently. Keep all remaining targets.
                                let remaining: Vec<_> = queue.drain(..).collect();
                                self.clear_staged_ids(&remaining);
                                return;
                            }
                            if !finalized_any {
                                // Nothing linked to the cohort yet, so a
                                // conditional cleanup cannot leave dangling
                                // references to an earlier cycle member.
                                let _ = delete_group_record(
                                    state,
                                    &group_id,
                                    Some(condition),
                                    Some(&group_realm),
                                )
                                .await;
                                let remaining: Vec<_> = queue.drain(..).collect();
                                self.discard_staged(state, remaining).await;
                                return;
                            }
                            // Earlier links remain valid because the failed
                            // and not-yet-finalized records are retained.
                        }
                    }
                }
                Staged::User {
                    index: i,
                    alias,
                    user,
                    manager,
                    projection,
                } => {
                    let condition =
                        Condition::new(user.realm_id.clone(), &user_version(state, &user));
                    let user_id = user.id.clone();
                    let user_realm = user.realm_id.clone();
                    let mut enterprise = user.enterprise_json.clone();
                    if !enterprise.is_object() {
                        enterprise = Value::Object(Default::default());
                    }
                    if let Some(object) = enterprise.as_object_mut() {
                        object.insert("manager".to_string(), manager);
                    }
                    let req = CreateUser {
                        realm: Some(user_realm.clone()),
                        external_id: user.external_id.clone(),
                        user_name: user.user_name.clone(),
                        name: Some(user.name_json.clone()),
                        emails: Some(user.emails_json.clone()),
                        enterprise: Some(enterprise),
                        active: Some(user.active),
                        custom: Default::default(),
                    };
                    match replace_user_record(
                        state,
                        &user_id,
                        req,
                        Some(condition.clone()),
                        Some(&user_realm),
                    )
                    .await
                    {
                        Ok(user) => {
                            record(
                                &mut self.results[i],
                                self.budget,
                                bulk_success(
                                    "POST".into(),
                                    alias,
                                    "201",
                                    Some(format!("/scim/v2/Users/{}", user.id)),
                                    Some(user_response(state, user, &projection)),
                                ),
                            );
                            finalized_any = true;
                        }
                        Err(error) => {
                            self.ids[i] = None;
                            let conflict = matches!(error.status_code(), 404 | 412);
                            if conflict {
                                self.error(i, alias, circular_conflict().into());
                            } else {
                                record(
                                    &mut self.results[i],
                                    self.budget,
                                    bulk_write_error(alias, error),
                                );
                            }
                            if conflict {
                                let remaining: Vec<_> = queue.drain(..).collect();
                                self.clear_staged_ids(&remaining);
                                return;
                            }
                            if !finalized_any {
                                let _ = delete_user_record(
                                    state,
                                    &user_id,
                                    true,
                                    Some(condition),
                                    Some(&user_realm),
                                )
                                .await;
                                let remaining: Vec<_> = queue.drain(..).collect();
                                self.discard_staged(state, remaining).await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    fn clear_staged_ids(&mut self, staged: &[Staged]) {
        for item in staged {
            let index = match item {
                Staged::Group { index, .. } | Staged::User { index, .. } => *index,
            };
            self.ids[index] = None;
        }
    }

    async fn discard_staged<R: Repository>(&mut self, state: &SharedState<R>, staged: Vec<Staged>) {
        // No links have been written yet. Remove only unchanged staging records.
        for item in staged {
            match item {
                Staged::Group {
                    index: i,
                    alias,
                    group,
                    ..
                } => {
                    let _ = delete_group_record(
                        state,
                        &group.id,
                        Some(stage_version(&group)),
                        Some(&group.realm_id),
                    )
                    .await;
                    self.ids[i] = None;
                    self.error(i, alias, circular_conflict().into());
                }
                Staged::User {
                    index: i,
                    alias,
                    user,
                    ..
                } => {
                    let condition =
                        Condition::new(user.realm_id.clone(), &user_version(state, &user));
                    let _ = delete_user_record(
                        state,
                        &user.id,
                        true,
                        Some(condition),
                        Some(&user.realm_id),
                    )
                    .await;
                    self.ids[i] = None;
                    self.error(i, alias, circular_conflict().into());
                }
            }
        }
    }

    fn error(&mut self, i: usize, alias: Option<String>, error: WriteError) {
        if *self.budget > 0 {
            record(
                &mut self.results[i],
                self.budget,
                bulk_write_error(alias, error),
            );
        }
    }
}

fn circular_conflict() -> QidError {
    QidError::Conflict {
        message: "circular bulkId references could not be resolved".into(),
    }
}

fn stage_version(group: &ScimGroup) -> Condition {
    Condition::new(group.realm_id.clone(), &scim_group_version(group))
}
