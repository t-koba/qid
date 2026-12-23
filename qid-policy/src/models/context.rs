use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FieldKind {
    Text,
    Number,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyField {
    Groups,
    Roles,
    Entitlements,
    Posture,
    Acr,
    AuthAgeSeconds,
    RiskScore,
    ResourceHost,
    ResourceAction,
    SubjectId,
    DeviceId,
    PepRegistration,
}

impl PolicyField {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path.strip_prefix("context.").unwrap_or(path) {
            "group" | "groups" => Some(Self::Groups),
            "role" | "roles" => Some(Self::Roles),
            "entitlement" | "entitlements" => Some(Self::Entitlements),
            "posture" | "device.posture" => Some(Self::Posture),
            "acr" | "auth.acr" => Some(Self::Acr),
            "auth_age_seconds" | "auth.age_seconds" => Some(Self::AuthAgeSeconds),
            "risk_score" | "risk.score" => Some(Self::RiskScore),
            "resource.host" => Some(Self::ResourceHost),
            "resource.action" => Some(Self::ResourceAction),
            "subject_id" | "subject" | "principal" => Some(Self::SubjectId),
            "device_id" | "device.id" => Some(Self::DeviceId),
            "pep_registration" | "pep.registration" => Some(Self::PepRegistration),
            _ => None,
        }
    }

    pub(super) fn kind(self) -> FieldKind {
        match self {
            Self::AuthAgeSeconds | Self::RiskScore => FieldKind::Number,
            Self::Groups
            | Self::Roles
            | Self::Entitlements
            | Self::Posture
            | Self::Acr
            | Self::ResourceHost
            | Self::ResourceAction
            | Self::SubjectId
            | Self::DeviceId
            | Self::PepRegistration => FieldKind::Text,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PolicyContext {
    pub subject_id: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub entitlements: Vec<String>,
    pub device_id: Option<String>,
    pub posture: Vec<String>,
    pub acr: Option<String>,
    pub auth_age_seconds: Option<u64>,
    pub risk_score: Option<u64>,
    pub resource_host: Option<String>,
    pub resource_action: Option<String>,
    pub pep_registration: Option<String>,
}

impl PolicyContext {
    pub fn effective_pep_registration(&self) -> Option<&str> {
        self.pep_registration.as_deref()
    }

    /// Resolve a field path to its evidence values, or `None` when the input
    /// is absent. Absence is never replaced with a favorable stand-in: an
    /// unknown risk score is not zero risk, and a missing authentication age
    /// is not fresh authentication. Present-but-empty lists stay `Some`.
    pub fn resolve_field_path(&self, path: &str) -> Option<Vec<Value>> {
        match PolicyField::parse(path)? {
            PolicyField::Groups => Some(
                self.groups
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
            PolicyField::Roles => Some(
                self.roles
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
            PolicyField::Entitlements => Some(
                self.entitlements
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
            PolicyField::Posture => Some(
                self.posture
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
            PolicyField::Acr => self.acr.clone().map(|acr| vec![Value::String(acr)]),
            PolicyField::AuthAgeSeconds => self
                .auth_age_seconds
                .map(|age| vec![Value::Number(age.into())]),
            PolicyField::RiskScore => self
                .risk_score
                .map(|score| vec![Value::Number(score.into())]),
            PolicyField::ResourceHost => self
                .resource_host
                .clone()
                .map(|host| vec![Value::String(host)]),
            PolicyField::ResourceAction => self
                .resource_action
                .clone()
                .map(|action| vec![Value::String(action)]),
            PolicyField::SubjectId => self
                .subject_id
                .clone()
                .map(|subject| vec![Value::String(subject)]),
            PolicyField::DeviceId => self
                .device_id
                .clone()
                .map(|device| vec![Value::String(device)]),
            PolicyField::PepRegistration => self
                .effective_pep_registration()
                .map(|registration| vec![Value::String(registration.to_string())]),
        }
    }

    pub fn in_group(&self, group_name: &str) -> bool {
        self.groups.iter().any(|g| g == group_name)
    }

    pub fn action_matches(&self, action_pattern: &str) -> bool {
        match &self.resource_action {
            Some(actual) => {
                if action_pattern == "*" {
                    return true;
                }
                action_pattern == actual
            }
            None => false,
        }
    }

    pub fn host_matches(&self, host_pattern: &str) -> bool {
        match &self.resource_host {
            Some(actual) => glob_match(host_pattern, actual),
            None => false,
        }
    }
}

pub(super) fn glob_match(pattern: &str, value: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return false;
    };
    if !value.starts_with(first) {
        return false;
    }
    let mut rest = &value[first.len()..];
    let rest_parts: Vec<&str> = parts.collect();
    if rest_parts.is_empty() {
        return rest.is_empty();
    }
    for (index, part) in rest_parts.iter().enumerate() {
        if index + 1 == rest_parts.len() {
            return rest.ends_with(part);
        }
        if part.is_empty() {
            continue;
        }
        let Some(position) = rest.find(part) else {
            return false;
        };
        rest = &rest[position + part.len()..];
    }
    true
}
