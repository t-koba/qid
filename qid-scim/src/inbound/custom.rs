//! User extensions and SCIM response projection.
use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose};
use qid_core::{
    config::{CustomScimAttributeConfig, CustomScimSchemaConfig, ScimProtocolConfig},
    error::{QidError, QidResult},
    models::{ScimCustomAttributes, ScimUser},
    state::SharedState,
    util::urn_lexically_eq,
};
use serde_json::{Map, Value};

use super::schemas::{CORE_GROUP_SCHEMA, MEMBER_SUBATTRIBUTES};
use super::{CORE_USER_SCHEMA, PatchRequest, enterprise, has_urn_scheme, unsupported_schema_error};
use crate::{
    CORE_DEVICE_SCHEMA, ENTERPRISE_USER_SCHEMA, QID_DEVICE_METADATA_SCHEMA,
    QID_EVENT_SUBSCRIPTION_SCHEMA,
};

type Attributes = BTreeMap<String, Value>;
pub(crate) type Schemas = [CustomScimSchemaConfig];

pub(crate) fn protocol<'a, R>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Option<&'a ScimProtocolConfig> {
    let scim = &state
        .config
        .realms
        .iter()
        .find(|r| r.id == realm)?
        .protocols
        .scim;
    // Custom values require a realm key for opaque resource versions. Enabled
    // SCIM realms already require that key during configuration validation.
    scim.cursor_secret.as_ref()?;
    Some(scim)
}

pub(super) fn configured<'a, R>(state: &'a SharedState<R>, realm: &str) -> &'a Schemas {
    protocol(state, realm).map_or(&[], |scim| &scim.custom_schemas)
}

mod projection;
pub(crate) use projection::Projection;
pub(crate) use schema::filter_attribute;
pub(crate) use validation::valid_scalar;
pub(super) use write::{Input, finish_write, patch, patch_object};
mod schema;
mod validation;
mod write;
