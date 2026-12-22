use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ScimProtocolConfig {
    pub enabled: bool,
    pub base_path: String,
    pub max_bulk_operations: usize,
    pub max_bulk_payload_size_bytes: usize,
    pub cursor_secret: Option<String>,
    /// Host allowlist for SCIM EventSubscription callback URLs.
    ///
    /// Entries are host names only. Exact hosts are matched literally and
    /// wildcard entries must be of the form `*.example.com`.
    pub event_callback_allowed_hosts: Vec<String>,
    /// Optional, realm-local SCIM User extensions with flat attributes.
    pub custom_schemas: Vec<CustomScimSchemaConfig>,
}

impl Default for ScimProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_path: "/scim/v2".to_string(),
            max_bulk_operations: 100,
            max_bulk_payload_size_bytes: 1024 * 1024,
            cursor_secret: None,
            event_callback_allowed_hosts: Vec::new(),
            custom_schemas: Vec::new(),
        }
    }
}

/// A configurable SCIM User extension.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomScimSchemaConfig {
    /// The schema URN, e.g. "urn:ietf:params:scim:schemas:extension:custom:2.0:Profile"
    pub id: String,
    /// Stable storage and filter key; defaults to the ASCII-lowercased schema URN.
    #[serde(default)]
    pub storage_key: Option<String>,
    /// Human-readable name.
    pub name: String,
    /// Brief description.
    pub description: String,
    /// Attribute definitions following SCIM 2.0 attribute format.
    #[serde(default)]
    pub attributes: Vec<CustomScimAttributeConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomScimAttributeConfig {
    pub name: String,
    #[serde(default = "default_scim_attr_type")]
    pub r#type: String,
    #[serde(default)]
    pub multi_valued: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub case_exact: bool,
    #[serde(default)]
    pub mutability: String,
    #[serde(default)]
    pub returned: String,
}

fn default_scim_attr_type() -> String {
    "string".to_string()
}

impl CustomScimSchemaConfig {
    /// Storage/query key for [`crate::models::ScimCustomAttributes`].
    pub fn storage_key(&self) -> String {
        self.storage_key
            .clone()
            .unwrap_or_else(|| self.id.to_ascii_lowercase())
    }
}

impl CustomScimAttributeConfig {
    pub fn mutability(&self) -> &str {
        if self.mutability.is_empty() {
            "readWrite"
        } else {
            &self.mutability
        }
    }

    pub fn returned(&self) -> &str {
        if !self.returned.is_empty() {
            &self.returned
        } else if self.mutability() == "writeOnly" {
            "never"
        } else {
            "default"
        }
    }
}

impl ScimProtocolConfig {
    pub(crate) fn validate_custom_schemas(&self, realm: &str) -> crate::error::QidResult<()> {
        let error = |detail: &str| crate::error::QidError::Config {
            message: format!("realm {realm} SCIM custom_schemas: {detail}"),
        };
        // RFC 7644 §3.10 compares a qualified path's schema prefix ASCII
        // case-insensitively, so schema IDs must be unique case-insensitively.
        let mut ids: HashMap<String, &CustomScimSchemaConfig> = HashMap::new();
        let mut storage_keys = HashSet::new();
        for schema in &self.custom_schemas {
            let id = schema.id.to_ascii_lowercase();
            if !valid_scim_schema_urn(&id)
                || id.starts_with("urn:ietf:params:scim:schemas:core:")
                || id.starts_with("urn:ietf:params:scim:api:messages:")
                || matches!(
                    id.as_str(),
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user"
                        | "urn:ietf:params:scim:schemas:extension:device:2.0:device"
                )
            {
                return Err(error("expected a unique, non-reserved schema URN"));
            }
            if ids.insert(id, schema).is_some() {
                return Err(error("expected a unique, non-reserved schema URN"));
            }
            let key = schema.storage_key();
            // SQLite filters address these keys as quoted JSON path labels.
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|ch| ch.is_ascii_graphic() && !matches!(ch, b'"' | b'\\'))
            {
                return Err(error(
                    "expected a non-blank storage key using printable ASCII without spaces, double quotes, or backslashes",
                ));
            }
            if !storage_keys.insert(key) {
                return Err(error("expected a unique storage key"));
            }
            if schema.name.trim().is_empty() || schema.name.chars().any(char::is_control) {
                return Err(error(
                    "expected a non-blank schema name without control characters",
                ));
            }
            if schema.attributes.is_empty() {
                return Err(error("each schema must define at least one attribute"));
            }
            let mut attributes = HashSet::new();
            for attr in &schema.attributes {
                let mut name = attr.name.bytes();
                if !name.next().is_some_and(|ch| ch.is_ascii_alphabetic())
                    || !name.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
                    || !attributes.insert(attr.name.to_ascii_lowercase())
                {
                    return Err(error(
                        "expected a unique SCIM attribute name within each schema",
                    ));
                }
                if attr.r#type == "complex" {
                    return Err(error(
                        "complex attributes require subattributes and are unsupported",
                    ));
                }
                if !matches!(
                    attr.r#type.as_str(),
                    "string"
                        | "boolean"
                        | "integer"
                        | "decimal"
                        | "dateTime"
                        | "binary"
                        | "reference"
                ) {
                    return Err(error("unsupported attribute type"));
                }
                if !matches!(
                    attr.mutability(),
                    "readWrite" | "readOnly" | "immutable" | "writeOnly"
                ) || (attr.required && attr.mutability() == "readOnly")
                {
                    return Err(error(
                        "invalid attribute mutability (readOnly cannot be required)",
                    ));
                }
                if !matches!(attr.returned(), "always" | "never" | "default" | "request")
                    || (attr.mutability() == "writeOnly" && attr.returned() != "never")
                {
                    return Err(error(
                        "invalid returned metadata (writeOnly must be never returned)",
                    ));
                }
                if attr.case_exact && attr.r#type != "string" {
                    return Err(error("case_exact applies only to string attributes"));
                }
            }
        }
        if ids.keys().any(|id| {
            id.rsplit_once(':').is_some_and(|(prefix, name)| {
                ids.get(prefix).is_some_and(|schema| {
                    schema
                        .attributes
                        .iter()
                        .any(|attr| attr.name.eq_ignore_ascii_case(name))
                })
            })
        }) {
            return Err(error(
                "a schema URN conflicts with a qualified attribute path",
            ));
        }
        Ok(())
    }
}

// RFC 8141 assigned-name syntax, without optional URI components or literal commas, which
// collide with SCIM attribute paths or query selectors.
fn valid_scim_schema_urn(id: &str) -> bool {
    let Some((nid, nss)) = id.strip_prefix("urn:").and_then(|id| id.split_once(':')) else {
        return false;
    };
    let nid = nid.as_bytes();
    if !(2..=32).contains(&nid.len())
        || nid == b"urn"
        || !nid[0].is_ascii_alphanumeric()
        || !nid[nid.len() - 1].is_ascii_alphanumeric()
        || !nid
            .iter()
            .all(|ch| ch.is_ascii_alphanumeric() || *ch == b'-')
        || nss.is_empty()
        || nss.starts_with('/')
    {
        return false;
    }
    let mut bytes = nss.bytes();
    while let Some(ch) = bytes.next() {
        if ch == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|ch| ch.is_ascii_hexdigit())) {
                return false;
            }
        } else if !ch.is_ascii_alphanumeric() && !b"-._~!$&'()*+;=:@/".contains(&ch) {
            return false;
        }
    }
    true
}
