use super::*;
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Which configured trust admitted a CIMD identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdAdmissionKind {
    Exact,
    Boundary,
}

/// Borrowed admission for one identifier in one realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdAdmission<'a> {
    Exact(&'a CimdClientConfig),
    Boundary(&'a CimdBoundaryConfig),
}

impl<'a> CimdAdmission<'a> {
    pub fn kind(&self) -> CimdAdmissionKind {
        match self {
            CimdAdmission::Exact(_) => CimdAdmissionKind::Exact,
            CimdAdmission::Boundary(_) => CimdAdmissionKind::Boundary,
        }
    }

    pub fn is_boundary(&self) -> bool {
        matches!(self, CimdAdmission::Boundary(_))
    }

    pub fn timeout(&self) -> Duration {
        match self {
            CimdAdmission::Exact(policy) => policy.timeout(),
            CimdAdmission::Boundary(boundary) => boundary.timeout(),
        }
    }

    pub fn max_bytes(&self) -> usize {
        match self {
            CimdAdmission::Exact(policy) => policy.max_bytes,
            CimdAdmission::Boundary(boundary) => boundary.max_bytes,
        }
    }

    pub fn resource(&self) -> &str {
        match self {
            CimdAdmission::Exact(policy) => &policy.resource,
            CimdAdmission::Boundary(boundary) => &boundary.resource,
        }
    }

    pub fn allowed_scopes(&self) -> &[String] {
        match self {
            CimdAdmission::Exact(policy) => &policy.allowed_scopes,
            CimdAdmission::Boundary(boundary) => &boundary.allowed_scopes,
        }
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        match self {
            CimdAdmission::Exact(policy) => policy.allows(resources, scopes),
            CimdAdmission::Boundary(boundary) => boundary.allows(resources, scopes),
        }
    }
}

/// Whether a suffix is a registrable-looking domain: lowercase ASCII labels of
/// `[a-z0-9-]` separated by dots, at least two labels, no leading or trailing
/// hyphen or dot, each label at most 63 bytes, total at most 253 bytes, and
/// never an IP literal.
fn is_valid_cimd_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > 253 {
        return false;
    }
    if suffix.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if !suffix
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }
    if suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.starts_with('-')
        || suffix.ends_with('-')
        || suffix.contains("..")
    {
        return false;
    }
    let mut labels = suffix.split('.');
    let mut count = 0;
    for label in labels.by_ref() {
        count += 1;
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    count >= 2
}

fn validate_cimd_limits(
    timeout_seconds: u64,
    max_bytes: usize,
    realm_id: &str,
    path: &str,
) -> QidResult<()> {
    let timeout = Duration::from_secs(timeout_seconds);
    if max_bytes == 0 || timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
        return Err(QidError::Config {
            message: format!("realm {realm_id} {path}: invalid timeout_seconds or max_bytes"),
        });
    }
    Ok(())
}

fn validate_cimd_target(
    realm: &RealmConfig,
    resource: &str,
    allowed_scopes: &[String],
    realm_id: &str,
    path: &str,
) -> QidResult<()> {
    let mut seen = HashSet::new();
    // RFC 6749 §3.3 scope-token; this profile neither authenticates users nor issues refresh tokens.
    if allowed_scopes.is_empty()
        || allowed_scopes.iter().any(|scope| {
            scope.is_empty()
                || matches!(scope.as_str(), "openid" | "offline_access")
                || !scope
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
                || !seen.insert(scope)
        })
    {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} {path}: empty, invalid, reserved or duplicate allowed_scopes"
            ),
        });
    }
    // Realm validation already established unique resource indicators.
    crate::oauth::resolve_authorization_audience(
        realm,
        &[],
        std::slice::from_ref(&resource.to_string()),
        allowed_scopes,
    )
    .map_err(|_| QidError::Config {
        message: format!(
            "realm {realm_id} {path}: unknown resource or allowed_scopes exceed server limits"
        ),
    })?;
    Ok(())
}

/// Local limits for one public Client ID Metadata Document, not a registration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CimdClientConfig {
    pub client_id: String,
    pub address: std::net::IpAddr,
    pub timeout_seconds: u64,
    pub max_bytes: usize,
    pub resource: String,
    pub allowed_scopes: Vec<String>,
}

impl CimdClientConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        resources == std::slice::from_ref(&self.resource)
            && !scopes.is_empty()
            && scopes
                .iter()
                .all(|scope| self.allowed_scopes.contains(scope))
    }

    pub(in crate::config) fn validate(&self, realm: &RealmConfig, index: usize) -> QidResult<()> {
        let path = format!("protocols.oauth.cimd_clients[{index}]");
        let invalid = |reason: &str| QidError::Config {
            message: format!("realm {} {path}: {reason}", realm.id),
        };
        if crate::oauth::cimd::source_url(
            &self.client_id,
            self.address,
            self.timeout(),
            self.max_bytes,
        )
        .is_none()
        {
            return Err(invalid(
                "invalid client_id, address, timeout_seconds or max_bytes",
            ));
        }
        validate_cimd_target(
            realm,
            &self.resource,
            &self.allowed_scopes,
            &realm.id,
            &path,
        )?;
        Ok(())
    }
}

/// Realm-level CIMD trust boundary admitting clients without per-client records.
/// No concrete identifiers are configured here; admission is by host suffix.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CimdBoundaryConfig {
    pub allowed_host_suffixes: Vec<String>,
    pub timeout_seconds: u64,
    pub max_bytes: usize,
    pub resource: String,
    pub allowed_scopes: Vec<String>,
}

impl CimdBoundaryConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        resources == std::slice::from_ref(&self.resource)
            && !scopes.is_empty()
            && scopes
                .iter()
                .all(|scope| self.allowed_scopes.contains(scope))
    }

    /// Suffix match for a validated identifier host: exact or subdomain only.
    /// IP literals never match; lookalikes without a dot boundary do not match.
    pub fn matches_host(&self, host: &str) -> bool {
        let host_lower = host.to_ascii_lowercase();
        if host_lower.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        self.allowed_host_suffixes
            .iter()
            .any(|suffix| host_lower == *suffix || host_lower.ends_with(&format!(".{suffix}")))
    }

    pub(in crate::config) fn validate(&self, realm: &RealmConfig) -> QidResult<()> {
        const PATH: &str = "protocols.oauth.cimd_boundary";
        let invalid = |reason: &str| QidError::Config {
            message: format!("realm {} {PATH}: {reason}", realm.id),
        };
        if self.allowed_host_suffixes.is_empty() {
            return Err(invalid("allowed_host_suffixes must not be empty"));
        }
        let mut seen = HashSet::new();
        for suffix in &self.allowed_host_suffixes {
            if !seen.insert(suffix) || !is_valid_cimd_suffix(suffix) {
                return Err(invalid("empty, invalid or duplicate allowed_host_suffixes"));
            }
        }
        validate_cimd_limits(self.timeout_seconds, self.max_bytes, &realm.id, PATH)?;
        validate_cimd_target(realm, &self.resource, &self.allowed_scopes, &realm.id, PATH)?;
        Ok(())
    }
}
