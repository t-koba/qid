//! RFC 7644 §3.7: only successful creates publish permanent IDs, and only
//! operations in this batch and realm may look them up.

use std::collections::HashMap;

use serde_json::Value;

use super::{
    BulkOperation, apply_bulk_operation, bulk_error, bulk_success, bulk_write_error,
    group_response, normalize_bulk_path, user_response,
};
use crate::{
    ENTERPRISE_USER_SCHEMA,
    inbound::{
        custom::Projection,
        enterprise,
        groups::build_group,
        parse_create_group, parse_create_user, patch_path,
        users::{build_user, publish_user_write},
    },
    response::resource_location,
};
use qid_core::{
    error::{QidError, QidResult},
    models::{ScimGroup, ScimUser},
    state::SharedState,
    util::urn_lexically_eq,
};
use qid_storage::{ScimCreate, prelude::Repository};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Resource {
    User,
    Group,
    Device,
    EventSubscription,
}

impl Resource {
    fn of_path(path: &str) -> Option<(Self, Option<&str>)> {
        match path {
            "/Users" | "Users" => Some((Self::User, None)),
            "/Groups" | "Groups" => Some((Self::Group, None)),
            "/Devices" | "Devices" => Some((Self::Device, None)),
            "/EventSubscriptions" | "EventSubscriptions" => Some((Self::EventSubscription, None)),
            _ => [
                ("/Users/", Self::User),
                ("/Groups/", Self::Group),
                ("/Devices/", Self::Device),
                ("/EventSubscriptions/", Self::EventSubscription),
            ]
            .into_iter()
            .find_map(|(prefix, resource)| {
                path.strip_prefix(prefix).map(|id| (resource, Some(id)))
            }),
        }
    }

    fn collection(self) -> &'static str {
        match self {
            Self::User => "/Users",
            Self::Group => "/Groups",
            Self::Device => "/Devices",
            Self::EventSubscription => "/EventSubscriptions",
        }
    }
}

// Visit exactly the writable resource-reference fields, not free text or
// custom attributes. Use the normal dispatcher to validate the actual write.
fn visit_references<'a>(
    op: &mut BulkOperation,
    base: &str,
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
                    visit_members(value, base, &mut lookup);
                }
            }
        }
        (Resource::Group, "PATCH", Some(_)) => {
            for (path, value) in patch_values(data) {
                let path = patch_path::qualified_core_attribute(
                    &path,
                    super::super::schemas::CORE_GROUP_SCHEMA,
                    &["members"],
                )
                .unwrap_or(&path);
                if path.eq_ignore_ascii_case("members") {
                    visit_members(value, base, &mut lookup);
                }
            }
        }
        (Resource::User, "POST", None) | (Resource::User, "PUT", Some(_)) => {
            for extension in enterprise_fields(data) {
                visit_manager(extension, base, &mut lookup);
            }
        }
        (Resource::User, "PATCH", Some(_)) => {
            for (path, value) in patch_values(data) {
                if path.is_empty() {
                    for extension in enterprise_fields(value) {
                        visit_manager(extension, base, &mut lookup);
                    }
                    for extension in fields(value, "enterprise") {
                        visit_manager(extension, base, &mut lookup);
                    }
                } else if patch_path::enterprise_container(&path) {
                    visit_manager(value, base, &mut lookup);
                } else if let Some(attribute) = patch_path::enterprise_attribute(&path) {
                    if attribute.eq_ignore_ascii_case(enterprise::MANAGER) {
                        manager_fields(value, base, &mut lookup);
                    } else {
                        match enterprise::subattribute(attribute) {
                            Some(("value", _)) => {
                                substitute(value, base, Some(Resource::User), false, &mut lookup)
                            }
                            Some(("$ref", _)) => {
                                substitute(value, base, Some(Resource::User), true, &mut lookup)
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn fields<'a>(data: &'a mut Value, name: &'a str) -> impl Iterator<Item = &'a mut Value> {
    matching_fields(data, move |key| key.eq_ignore_ascii_case(name))
}

fn enterprise_fields(data: &mut Value) -> impl Iterator<Item = &mut Value> {
    matching_fields(data, |key| urn_lexically_eq(key, ENTERPRISE_USER_SCHEMA))
}

fn matching_fields(
    data: &mut Value,
    matches: impl Fn(&str) -> bool,
) -> impl Iterator<Item = &mut Value> {
    data.as_object_mut()
        .into_iter()
        .flatten()
        .filter_map(move |(key, value)| matches(key).then_some(value))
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
    base: &str,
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
                } else if kind.eq_ignore_ascii_case("Device") {
                    Some(Resource::Device)
                } else {
                    None
                }
            });
        for field in fields(member, "value") {
            substitute(field, base, expected, false, lookup);
        }
        // Group `$ref` stays unadvertised and rejected by validation, so a
        // `bulkId:` there can never be stored unresolved.
    }
}

fn visit_manager<'a>(
    extension: &mut Value,
    base: &str,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    for manager in fields(extension, enterprise::MANAGER) {
        manager_fields(manager, base, lookup);
    }
}

fn manager_fields<'a>(
    manager: &mut Value,
    base: &str,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    for field in fields(manager, "value") {
        substitute(field, base, Some(Resource::User), false, lookup);
    }
    for field in fields(manager, "$ref") {
        substitute(field, base, Some(Resource::User), true, lookup);
    }
}

fn substitute<'a>(
    field: &mut Value,
    base: &str,
    expected: Option<Resource>,
    uri: bool,
    lookup: &mut impl FnMut(&str, Option<Resource>) -> Option<&'a str>,
) {
    if let Value::String(value) = field
        && let Some(alias) = value.strip_prefix("bulkId:")
        && let Some(id) = lookup(alias, expected)
    {
        *value = if uri {
            resource_location(&format!("{base}/Users"), id)
        } else {
            id.to_owned()
        };
    }
}

pub(super) async fn apply<R: Repository>(
    state: &SharedState<R>,
    base: &str,
    context_realm: Option<&str>,
    operations: Vec<Value>,
    fail_on_errors: usize,
) -> Vec<Value> {
    let default_realm = crate::inbound::default_realm();
    let mut aliases = HashMap::new();
    let mut creates = vec![None; operations.len()];
    let mut realms = vec![context_realm.map(str::to_owned); operations.len()];
    let mut operations: Vec<_> = operations
        .into_iter()
        .enumerate()
        .map(|(i, raw)| {
            let bulk_id = raw.get("bulkId").and_then(Value::as_str).map(str::to_owned);
            let method = raw
                .get("method")
                .and_then(Value::as_str)
                .filter(|method| !method.is_empty())
                .map(str::to_ascii_uppercase);
            // A malformed POST cannot supply an ID, but its declared alias is
            // still ambiguous if another POST uses the same one.
            if let Some(alias) = bulk_id.as_ref().filter(|id| !id.trim().is_empty())
                && raw
                    .get("method")
                    .and_then(Value::as_str)
                    .is_some_and(|method| method.eq_ignore_ascii_case("POST"))
            {
                aliases
                    .entry(alias.clone())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(i));
            }
            let op = BulkOperation::parse(raw, i)
                .map_err(|detail| bulk_error(method.as_deref(), bulk_id, "400", &detail));
            if let Ok(op) = &op {
                if op.method.eq_ignore_ascii_case("POST")
                    && let Some((resource, None)) =
                        Resource::of_path(&normalize_bulk_path(&op.path).0)
                {
                    creates[i] = Some(resource);
                }
                if realms[i].is_none()
                    && (creates[i].is_some() || op.method.eq_ignore_ascii_case("PUT"))
                {
                    let supplied = op
                        .data
                        .as_ref()
                        .and_then(|data| data.get("realm"))
                        .and_then(Value::as_str);
                    // A conditional PUT without an explicit realm keeps the current
                    // realm. When resolving references, the write must then match it.
                    realms[i] = supplied
                        .or_else(|| {
                            (creates[i].is_some() || op.version.is_none())
                                .then_some(default_realm.as_str())
                        })
                        .map(str::to_owned);
                }
            }
            Some(op)
        })
        .collect();
    let mut errors = vec![None; operations.len()];
    let mut edges = vec![Vec::new(); operations.len()];
    for (i, op) in operations.iter_mut().enumerate() {
        let Some(Ok(op)) = op else { continue };
        if op.method.eq_ignore_ascii_case("POST")
            && let Some(alias) = &op.bulk_id
            && aliases.get(alias) == Some(&None)
        {
            errors[i] = Some("duplicate bulkId");
            continue;
        }
        if creates[i].is_some() && op.version.is_some() {
            continue;
        }
        let mut realm = realms[i].clone();
        visit_references(op, base, |alias, expected| {
            let target = aliases.get(alias).copied().flatten().filter(|&target| {
                creates[target].is_some_and(|resource| expected.is_none_or(|kind| kind == resource))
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
            let Some(op) = operations[i].take() else {
                continue;
            };
            let mut op = match op {
                Ok(op) => op,
                Err(result) => {
                    record(&mut results[i], &mut budget, result);
                    continue;
                }
            };
            let result = if let Some(detail) = errors[i] {
                bulk_error(Some(&op.method), op.bulk_id, "400", detail)
            } else if !edges[i].is_empty()
                && !resolve(&mut op, base, |alias| lookup(&aliases, &ids, alias))
            {
                bulk_error(
                    Some(&op.method),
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
                apply_bulk_operation(state, realm, op, base).await
            };
            if result["status"] == "201" && creates[i].is_some() {
                ids[i] = result["response"]["id"].as_str().map(str::to_owned);
            }
            record(&mut results[i], &mut budget, result);
        } else {
            // Only parsed operations have edges. Do not dispatch a partial
            // cohort if a member cannot be taken.
            let Some(batch) = component
                .into_iter()
                .map(|i| Some((i, creates[i], operations[i].take()?.ok()?)))
                .collect()
            else {
                continue;
            };
            let mut cycle = Cycle {
                aliases: &aliases,
                ids: &mut ids,
                results: &mut results,
                budget: &mut budget,
            };
            cycle.apply(state, base, context_realm, batch).await;
        }
    }
    results.into_iter().flatten().collect()
}

fn resolve<'a>(
    op: &mut BulkOperation,
    base: &str,
    mut lookup: impl FnMut(&str) -> Option<&'a str>,
) -> bool {
    let mut resolved = true;
    visit_references(op, base, |alias, _| {
        let id = lookup(alias);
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

// The User variant is naturally larger; avoid boxing every prepared record.
#[allow(clippy::large_enum_variant)]
enum Prepared {
    Group(ScimGroup),
    User(ScimUser, Projection),
}

impl Prepared {
    fn build<R: Repository>(
        state: &SharedState<R>,
        realm: Option<&str>,
        resource: Resource,
        id: String,
        data: Value,
    ) -> QidResult<Self> {
        match resource {
            Resource::Group => {
                metrics::counter!("qid_scim_operations_total", "operation" => "create_group")
                    .increment(1);
                let mut req = parse_create_group(data)?;
                if let Some(realm) = realm {
                    req.realm = Some(realm.to_owned());
                }
                Ok(Self::Group(build_group(id, req)?))
            }
            Resource::User => {
                metrics::counter!("qid_scim_operations_total", "operation" => "create_user")
                    .increment(1);
                let mut req = parse_create_user(data)?;
                if let Some(realm) = realm {
                    req.realm = Some(realm.to_owned());
                }
                let projection = Projection::for_write(&req.custom);
                Ok(Self::User(build_user(state, id, req)?, projection))
            }
            // Devices and EventSubscriptions reference no other resource, so
            // they can never join a dependency cohort; they are created one
            // at a time by the dispatcher.
            Resource::Device | Resource::EventSubscription => {
                unreachable!("auxiliary resources cannot depend on another Bulk operation")
            }
        }
    }

    fn record(&self) -> ScimCreate<'_> {
        match self {
            Self::Group(group) => ScimCreate::Group(group),
            Self::User(user, _) => ScimCreate::User(user),
        }
    }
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
        base: &str,
        context_realm: Option<&str>,
        batch: Vec<(usize, Option<Resource>, BulkOperation)>,
    ) {
        // Provisional IDs are visible only inside this cohort until commit.
        let provisional: HashMap<_, _> = batch
            .iter()
            .map(|(i, _, _)| (*i, ulid::Ulid::new().to_string()))
            .collect();
        let prepared: Vec<_> = batch
            .into_iter()
            .map(|(i, resource, mut op)| {
                let resolved = resolve(&mut op, base, |alias| {
                    let target = self.aliases.get(alias).copied().flatten()?;
                    provisional
                        .get(&target)
                        .or(self.ids[target].as_ref())
                        .map(String::as_str)
                });
                let result = resource
                    .zip(op.data)
                    .filter(|_| resolved)
                    .ok_or_else(circular_conflict)
                    .and_then(|(resource, data)| {
                        Prepared::build(
                            state,
                            context_realm,
                            resource,
                            provisional[&i].clone(),
                            data,
                        )
                    });
                (i, op.bulk_id, result)
            })
            .collect();
        let records = prepared
            .iter()
            .map(|(_, _, result)| result.as_ref().map(Prepared::record))
            .collect::<Result<Vec<_>, _>>();
        let Ok(records) = records else {
            let mut failures = Vec::new();
            let mut peers = Vec::new();
            for (i, alias, result) in prepared {
                match result {
                    Err(error) => failures.push((i, alias, error)),
                    Ok(_) => peers.push((i, alias)),
                }
            }
            for (i, alias, error) in failures {
                self.error(i, alias, error);
            }
            for (i, alias) in peers {
                self.error(i, alias, circular_conflict());
            }
            return;
        };

        if let Err(failure) = state.repo.create_scim_batch(&records).await {
            // Report the failing insert on its own Bulk operation, even when
            // failOnErrors leaves no budget to report the rolled-back peers.
            let failed = failure.index.unwrap_or(0);
            let (i, alias, _) = &prepared[failed];
            self.error(*i, alias.clone(), failure.error);
            for (position, (i, alias, _)) in prepared.into_iter().enumerate() {
                if position != failed {
                    self.error(i, alias, circular_conflict());
                }
            }
            return;
        }
        for (i, alias, result) in prepared {
            let Ok(record) = result else {
                unreachable!("only prepared records can be committed");
            };
            let (id, (location, response)) = match record {
                Prepared::Group(group) => (group.id.clone(), group_response(group, base)),
                Prepared::User(user, projection) => {
                    publish_user_write(&user, "created");
                    (
                        user.id.clone(),
                        user_response(state, user, &projection, base),
                    )
                }
            };
            self.results[i] = Some(bulk_success(
                "POST".into(),
                alias,
                "201",
                Some(location),
                Some(response),
            ));
            self.ids[i] = Some(id);
        }
    }

    fn error(&mut self, i: usize, alias: Option<String>, error: QidError) {
        if *self.budget > 0 {
            record(
                &mut self.results[i],
                self.budget,
                bulk_write_error(Some("POST"), alias, error.into()),
            );
        }
    }
}

fn circular_conflict() -> QidError {
    QidError::Conflict {
        message: "circular bulkId cohort was not created".into(),
    }
}
