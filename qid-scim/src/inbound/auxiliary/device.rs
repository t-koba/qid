use qid_core::{error::QidResult, tenant::RealmId};
use qid_storage::{
    Repository, ScimDeleteCondition, ScimDeleteOutcome, ScimDeviceRecord, ScimMutationResult,
    ScimMutator, ScimResource,
};
use serde_json::Value;

use super::super::{
    DEVICE_METADATA_FIELDS, normalize_scim_attributes, parse_create_device, patch_path,
};
use super::patch::{check_read_only, decode_patch, invalid_path, invalid_value, required};
use super::resource::{AuxiliaryResource, COMMON_READ_ONLY, Op, realm_or_default};
use crate::inbound::write::{WriteError, WriteResult};
use crate::{CORE_DEVICE_SCHEMA, QID_DEVICE_METADATA_SCHEMA, scim_device_response};

fn device_field(
    device: &mut ScimDeviceRecord,
    field: &str,
    value: Option<Value>,
) -> WriteResult<()> {
    let value = value.unwrap_or_default();
    match patch_path::canonical(field, DEVICE_METADATA_FIELDS) {
        Some("manufacturer") => device.manufacturer = decode_patch(value, field)?,
        Some("model") => device.model = decode_patch(value, field)?,
        Some("os") => device.os = decode_patch(value, field)?,
        Some("osVersion") => device.os_version = decode_patch(value, field)?,
        Some("lastSeen") => device.last_seen = decode_patch(value, field)?,
        _ => return Err(invalid_path()),
    }
    Ok(())
}

#[axum::async_trait]
impl AuxiliaryResource for ScimDeviceRecord {
    const COLLECTION: &'static str = "Devices";
    const RESOURCE_TYPE: &'static str = "Device";
    fn from_resource(resource: ScimResource) -> Option<Self> {
        match resource {
            ScimResource::Device(record) => Some(record),
            _ => None,
        }
    }
    const SCHEMA: &'static str = CORE_DEVICE_SCHEMA;
    fn id(&self) -> &str {
        &self.id
    }
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>> {
        repo.get_scim_device(id).await
    }
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)> {
        repo.list_scim_devices_page(realm, offset, limit).await
    }

    const ATTRIBUTES: &'static [&'static str] = &[
        "schemas",
        "active",
        "externalId",
        "displayName",
        "mudUrl",
        QID_DEVICE_METADATA_SCHEMA,
    ];
    const READ_ONLY: &'static [&'static str] = COMMON_READ_ONLY;

    fn realm(&self) -> &str {
        &self.realm_id
    }
    fn render(&self, location: &str) -> (String, Value) {
        scim_device_response(self, location)
    }

    fn replace(&mut self, body: Value) -> QidResult<()> {
        let req = parse_create_device(body)?;
        let metadata = req.metadata.unwrap_or_default();
        self.active = req.active;
        self.external_id = req.external_id;
        self.display_name = req.display_name;
        self.mud_url = req.mud_url;
        self.manufacturer = metadata.manufacturer;
        self.model = metadata.model;
        self.os = metadata.os;
        self.os_version = metadata.os_version;
        self.last_seen = metadata.last_seen;
        Ok(())
    }

    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()> {
        if let Some(field) = patch_path::qualified_attribute(path, QID_DEVICE_METADATA_SCHEMA) {
            return device_field(self, field, value);
        }
        if path.eq_ignore_ascii_case(QID_DEVICE_METADATA_SCHEMA) {
            match op {
                Op::Remove => {
                    for field in DEVICE_METADATA_FIELDS {
                        device_field(self, field, None)?;
                    }
                    return Ok(());
                }
                Op::Add | Op::Replace => {
                    let Some(mut value) = value else {
                        return Err(invalid_value(
                            "device metadata extension must be a JSON object",
                        ));
                    };
                    normalize_scim_attributes(
                        &mut value,
                        DEVICE_METADATA_FIELDS,
                        "device metadata",
                    )
                    .map_err(WriteError::InvalidValue)?;
                    let Value::Object(fields) = value else {
                        return Err(invalid_value(
                            "device metadata extension must be a JSON object",
                        ));
                    };
                    if op == Op::Replace {
                        // Replacing the whole extension clears omitted optional fields;
                        // `add` merges the supplied object.
                        self.manufacturer = None;
                        self.model = None;
                        self.os = None;
                        self.os_version = None;
                        self.last_seen = None;
                    }
                    for (field, value) in fields {
                        device_field(self, &field, Some(value))?;
                    }
                    return Ok(());
                }
            }
        }
        let path = patch_path::qualified_attribute(path, CORE_DEVICE_SCHEMA).unwrap_or(path);
        let path = patch_path::canonical(path, super::super::DEVICE_ATTRIBUTES).unwrap_or(path);
        check_read_only::<Self>(path)?;
        match path {
            "active" => self.active = required(value, "active")?,
            "externalId" => {
                self.external_id = decode_patch(value.unwrap_or_default(), "externalId")?
            }
            "displayName" => {
                self.display_name = decode_patch(value.unwrap_or_default(), "displayName")?
            }
            "mudUrl" => self.mud_url = decode_patch(value.unwrap_or_default(), "mudUrl")?,
            _ => return Err(invalid_path()),
        }
        Ok(())
    }

    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>> {
        repo.mutate_scim_device(id, mutation).await
    }

    fn from_create(body: Value, context_realm: Option<&str>) -> QidResult<Self> {
        let req = parse_create_device(body)?;
        let realm_id = realm_or_default(context_realm, req.realm.as_deref());
        let metadata = req.metadata.unwrap_or_default();
        Ok(Self {
            id: req
                .id
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| ulid::Ulid::new().to_string()),
            realm_id,
            active: req.active,
            external_id: req.external_id,
            display_name: req.display_name,
            mud_url: req.mud_url,
            manufacturer: metadata.manufacturer,
            model: metadata.model,
            os: metadata.os,
            os_version: metadata.os_version,
            last_seen: metadata.last_seen,
        })
    }

    async fn insert<R: Repository>(repo: &R, record: &Self) -> QidResult<()> {
        repo.create_scim_device(record).await
    }

    async fn remove<R: Repository>(repo: &R, id: &str, realm: Option<&str>) -> QidResult<bool> {
        repo.delete_scim_device(id, realm).await
    }

    async fn remove_if<R: Repository>(
        repo: &R,
        id: &str,
        realm: Option<&str>,
        condition: ScimDeleteCondition<'_, Self>,
    ) -> QidResult<ScimDeleteOutcome> {
        repo.delete_scim_device_if(id, realm, condition).await
    }
}
