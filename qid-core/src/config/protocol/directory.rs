use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    /// Whether directory lifecycle (pulls and inbound HR) runs in this realm.
    /// A disabled realm skips pulls and refuses inbound HR batches.
    /// INTEROP §3 requires that directory sync be on by default for
    /// enterprise deployments.
    #[serde(default = "default_directory_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub providers: Vec<DirectoryProviderConfig>,
}

fn default_directory_enabled() -> bool {
    true
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            providers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryProviderConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub connection: DirectoryConnectionConfig,
    #[serde(default)]
    pub sync: DirectorySyncConfig,
    #[serde(default)]
    pub attribute_mapping: DirectoryAttributeMapping,
    #[serde(default)]
    pub webhook: Option<DirectoryWebhookConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConnectionConfig {
    pub url: String,
    #[serde(default)]
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub bind_password: Option<String>,
    #[serde(default)]
    pub base_dn: Option<String>,
    #[serde(default)]
    pub connect_timeout_seconds: Option<u64>,
    /// The page size an RFC 2696 paged search requests. A directory that does
    /// not implement the paging control fails the sync.
    #[serde(default)]
    pub page_size: Option<u32>,
    /// The most entries one search may collect. The default is
    /// [`MAX_DIRECTORY_SEARCH_ENTRIES`]; a realm whose directory holds more
    /// objects than the default raises it.
    #[serde(default)]
    pub max_entries: Option<u32>,
    /// Maximum CSV source file size in bytes. LDAP and AD ignore this setting.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
}

/// The most entries one directory search may collect when the configuration
/// does not say. The bound keeps a search's memory finite and is above the
/// number of objects the supported directory servers are documented to hold,
/// so an ordinary large directory still syncs.
/// The largest page size an RFC 2696 paged search can carry: the control's
/// size is an LDAP INTEGER, so values above `i32::MAX` are not representable
/// on the wire. Protocol-representable limit, not deployment policy.
pub const MAX_DIRECTORY_PAGE_SIZE: u32 = i32::MAX as u32;

pub const MAX_DIRECTORY_SEARCH_ENTRIES: u32 = 1_000_000;

/// The bind credentials a directory search uses, if any.
pub fn bind_credentials<'a>(
    bind_dn: Option<&'a str>,
    bind_password: Option<&'a str>,
) -> QidResult<Option<(&'a str, &'a str)>> {
    let password = bind_password.unwrap_or_default();
    let Some(dn) = bind_dn.map(str::trim) else {
        // A password without a bind DN would leave the search anonymous.
        if !password.trim().is_empty() {
            return Err(QidError::Config {
                message: "bind DN and bind password must both be set and non-blank".to_string(),
            });
        }
        return Ok(None);
    };
    if dn.is_empty() || password.trim().is_empty() {
        return Err(QidError::Config {
            message: "bind DN and bind password must both be set and non-blank".to_string(),
        });
    }
    valid_bind_dn(dn)?;
    Ok(Some((dn, password)))
}

/// Supported directory bindings, including non-pollable webhooks. `csv` reads the
/// historical HR workforce export from the local file `connection.url` names.
pub const DIRECTORY_PROVIDER_TYPES: [&str; 4] = ["ldap", "active-directory", "csv", "webhook"];

/// Providers eligible for periodic pulls; inbound webhook bindings are never polled.
pub const DIRECTORY_SYNC_PROVIDER_TYPES: [&str; 3] = ["ldap", "active-directory", "csv"];
/// The default most bytes an inbound HR webhook body may hold.
pub const DEFAULT_HR_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DirectoryWebhookConfig {
    pub max_request_bytes: usize,
    pub max_records: u32,
}
impl Default for DirectoryWebhookConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_HR_MAX_REQUEST_BYTES,
            max_records: MAX_DIRECTORY_SEARCH_ENTRIES,
        }
    }
}

/// Whether a bind DN carries a character a distinguished name cannot hold.
pub fn valid_bind_dn(dn: &str) -> QidResult<()> {
    for ch in dn.chars() {
        if (ch as u32) < 0x20 {
            return Err(QidError::Config {
                message: format!("bind DN contains control character U+{:04X}", ch as u32),
            });
        }
    }
    Ok(())
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_HR_MAX_REQUEST_BYTES as u64
}

impl Default for DirectoryConnectionConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            bind_dn: None,
            bind_password: None,
            base_dn: None,
            connect_timeout_seconds: Some(10),
            page_size: None,
            max_entries: None,
            max_file_bytes: default_max_file_bytes(),
            tls_insecure_skip_verify: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectorySyncConfig {
    #[serde(default)]
    pub user_search_filter: Option<String>,
    /// Unset keeps the LDAP/AD snapshot default enabled; CSV accepts only unset or false.
    #[serde(default)]
    pub deactivate_missing: Option<bool>,
}

impl Default for DirectorySyncConfig {
    fn default() -> Self {
        Self {
            user_search_filter: Some("(objectClass=user)".to_string()),
            deactivate_missing: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryAttributeMapping {
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub mail: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub department: Option<String>,
    #[serde(default)]
    pub manager_dn: Option<String>,
    /// LDAP enabled predicate. The connector currently supports only
    /// `!(userAccountControl:1.2.840.113556.1.4.803:=2)`; unsupported expressions
    /// and entries with missing or malformed `userAccountControl` fail closed.
    #[serde(default)]
    pub enabled: Option<String>,
}

impl Default for DirectoryAttributeMapping {
    fn default() -> Self {
        Self {
            uid: Some("sAMAccountName".to_string()),
            mail: Some("mail".to_string()),
            display_name: Some("displayName".to_string()),
            department: Some("department".to_string()),
            manager_dn: Some("manager".to_string()),
            enabled: Some("!(userAccountControl:1.2.840.113556.1.4.803:=2)".to_string()),
        }
    }
}
