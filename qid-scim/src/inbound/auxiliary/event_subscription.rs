use qid_core::{
    config::QidConfig,
    error::{QidError, QidResult},
    tenant::RealmId,
};
use qid_storage::{
    Repository, ScimDeleteCondition, ScimDeleteOutcome, ScimEventSubscriptionRecord,
    ScimMutationResult, ScimMutator, ScimResource,
};
use serde_json::Value;
use std::collections::HashSet;

use super::super::{parse_create_event_subscription, patch_path};
use super::patch::{check_read_only, invalid_path, invalid_value, required};
use super::resource::{AuxiliaryResource, Op, realm_or_default};
use crate::inbound::write::{WriteError, WriteResult};
use crate::{QID_EVENT_SUBSCRIPTION_SCHEMA, event_subscription_response, validate_realm_callback};

#[axum::async_trait]
impl AuxiliaryResource for ScimEventSubscriptionRecord {
    const COLLECTION: &'static str = "EventSubscriptions";
    const RESOURCE_TYPE: &'static str = "EventSubscription";
    fn from_resource(resource: ScimResource) -> Option<Self> {
        match resource {
            ScimResource::EventSubscription(record) => Some(record),
            _ => None,
        }
    }
    const SCHEMA: &'static str = QID_EVENT_SUBSCRIPTION_SCHEMA;
    fn id(&self) -> &str {
        &self.id
    }
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>> {
        repo.get_scim_event_subscription(id).await
    }
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)> {
        repo.list_scim_event_subscriptions_page(realm, offset, limit)
            .await
    }

    const ATTRIBUTES: &'static [&'static str] = &["schemas", "callback", "eventTypes", "enabled"];
    const READ_ONLY: &'static [&'static str] = &["id", "meta", "schemas", "realm", "createdAt"];

    fn realm(&self) -> &str {
        &self.realm_id
    }
    fn render(&self, location: &str) -> (String, Value) {
        event_subscription_response(self, location)
    }

    fn replace(&mut self, body: Value) -> QidResult<()> {
        let req = parse_create_event_subscription(body)?;
        self.callback_url = req.callback_url;
        self.event_types = req.event_types;
        self.enabled = req.enabled;
        Ok(())
    }

    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()> {
        let path =
            patch_path::qualified_attribute(path, QID_EVENT_SUBSCRIPTION_SCHEMA).unwrap_or(path);
        check_read_only::<Self>(path)?;
        match patch_path::canonical(path, Self::ATTRIBUTES) {
            Some("callback") => self.callback_url = required(value, "callback")?,
            Some("enabled") => {
                self.enabled = if op == Op::Remove {
                    // Match the create default because the stored representation
                    // always carries the optional attribute.
                    true
                } else {
                    required(value, "enabled")?
                };
            }
            Some("eventTypes") => {
                // `eventTypes` is a multi-valued string, not a complex attribute, so
                // RFC 7644 §3.5.2 value-path selectors do not apply. Any path with
                // a selector falls through to `invalidPath` below.
                if op == Op::Remove {
                    return Err(WriteError::Mutability(
                        "SCIM PATCH cannot remove required attributes",
                    ));
                }
                let value = value.ok_or(WriteError::Mutability(
                    "SCIM PATCH cannot remove required attributes",
                ))?;
                let types = decode_event_types(value)?;
                if op == Op::Add {
                    add_event_types(&mut self.event_types, types);
                } else {
                    self.event_types = types;
                }
            }
            // RFC 7644 §3.5.2 reserves `valuePath` for values of a complex
            // multi-valued attribute. `eventTypes` holds plain strings, so a
            // selector such as `eventTypes[value eq "x"]` is `invalidPath`.
            _ => return Err(invalid_path()),
        }
        Ok(())
    }

    fn validate(&self, config: &QidConfig) -> QidResult<()> {
        if self.event_types.is_empty() {
            return Err(QidError::BadRequest {
                message: "eventTypes must not be empty".into(),
            });
        }
        validate_realm_callback(config, &self.realm_id, &self.callback_url)
    }

    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>> {
        repo.mutate_scim_event_subscription(id, mutation).await
    }

    fn from_create(body: Value, context_realm: Option<&str>) -> QidResult<Self> {
        let req = parse_create_event_subscription(body)?;
        let realm_id = realm_or_default(context_realm, req.realm.as_deref());
        Ok(Self {
            id: req
                .id
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| ulid::Ulid::new().to_string()),
            realm_id,
            callback_url: req.callback_url,
            event_types: req.event_types,
            enabled: req.enabled,
            // Server-owned: a client-supplied `createdAt` is ignored.
            created_at: qid_core::util::now_seconds(),
        })
    }

    async fn insert<R: Repository>(repo: &R, record: &Self) -> QidResult<()> {
        repo.create_scim_event_subscription(record).await
    }

    async fn remove<R: Repository>(repo: &R, id: &str, realm: Option<&str>) -> QidResult<bool> {
        repo.delete_scim_event_subscription(id, realm).await
    }

    async fn remove_if<R: Repository>(
        repo: &R,
        id: &str,
        realm: Option<&str>,
        condition: ScimDeleteCondition<'_, Self>,
    ) -> QidResult<ScimDeleteOutcome> {
        repo.delete_scim_event_subscription_if(id, realm, condition)
            .await
    }
}

fn add_event_types(current: &mut Vec<String>, added: Vec<String>) {
    let mut existing: HashSet<_> = current.iter().cloned().collect();
    current.extend(
        added
            .into_iter()
            .filter(|event| existing.insert(event.clone())),
    );
}

/// PATCH `eventTypes` accepts one string or an array of strings. Any other
/// shape is `invalidValue`; an empty result is rejected by validation.
fn decode_event_types(value: Value) -> WriteResult<Vec<String>> {
    match value {
        Value::String(single) => Ok(vec![single]),
        Value::Array(items) => items
            .into_iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or_else(|| {
                    invalid_value("eventTypes must be a string or an array of strings")
                })
            })
            .collect(),
        _ => Err(invalid_value(
            "eventTypes must be a string or an array of strings",
        )),
    }
}
