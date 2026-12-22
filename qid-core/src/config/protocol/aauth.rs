use super::*;

/// Opt-in AAuth Person Server (draft-hardt-oauth-aauth-protocol-11, steps 1-2).
///
/// `person_server_issuer` is a dedicated Person Server identifier
/// (draft section 11.1.1): `https` scheme, lowercase ASCII host only, no
/// port, path, query, fragment, or userinfo, compared by exact string
/// equality. Absent disables the Person Server surface for the realm. One
/// realm per Person Server issuer.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AauthProtocolConfig {
    #[serde(default)]
    pub person_server_issuer: Option<String>,
    /// Filesystem path to the Person Server subject secret used to key
    /// future person-token `sub` derivation. The path string is not itself
    /// a secret. Optional and read only at state construction, never at
    /// config validation; absent means no issuance secret is loaded.
    #[serde(default)]
    pub subject_secret_file: Option<String>,
}

impl AauthProtocolConfig {
    /// Normalized Person Server origin (`https://host[:port]`), if configured.
    pub fn normalized_person_server_issuer(&self) -> Option<String> {
        self.person_server_issuer
            .as_deref()
            .and_then(normalize_person_server_origin)
    }

    pub(crate) fn validate(&self, realm: &str) -> QidResult<()> {
        if let Some(path) = self.subject_secret_file.as_deref() {
            if path.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.aauth.subject_secret_file must not be blank"
                    ),
                });
            }
            if self.person_server_issuer.is_none() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.aauth.subject_secret_file requires protocols.aauth.person_server_issuer"
                    ),
                });
            }
        }
        let Some(issuer) = self.person_server_issuer.as_deref() else {
            return Ok(());
        };
        if normalize_person_server_origin(issuer).is_none() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.aauth.person_server_issuer must be a Person Server identifier (https scheme, lowercase ASCII host, no port/path/query/fragment/userinfo)"
                ),
            });
        }
        Ok(())
    }
}

/// Canonical Person Server identifier for a configured value, if valid.
///
/// Draft section 11.1.1 server identifiers are exact strings: `https`
/// scheme, lowercase host, and no port, path, query, fragment, or userinfo
/// (no trailing slash). Any other spelling is rejected rather than
/// normalized, so the configured value and the served `issuer` coincide
/// byte for byte.
pub fn normalize_person_server_origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty()
        || host != host.to_ascii_lowercase()
        || !host.is_ascii()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    let canonical = format!("https://{host}");
    (value == canonical).then_some(canonical)
}

/// Host key for cross-realm uniqueness and request Host matching.
///
/// Person Server identifiers carry no port (served over default HTTPS
/// 443), so the key is the lowercase host plus the effective port 443.
/// Request Host values match case-insensitively and may spell the default
/// port explicitly; that tolerance is HTTP-layer only and never changes
/// the configured identifier.
pub fn person_server_host_key(value: &str) -> Option<(String, u16)> {
    let canonical = normalize_person_server_origin(value)?;
    let host = canonical.strip_prefix("https://")?;
    Some((host.to_string(), 443))
}
