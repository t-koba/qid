use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{
    oauth::{Device, ServiceAccount},
    workload::WorkloadIdentity,
};

/// A user account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub realm_id: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    #[serde(default)]
    pub failed_login_attempts: u32,
    #[serde(default)]
    pub locked_until: Option<u64>,
    /// Organization identifier for the `org` claim in assertions (§13.2).
    #[serde(default)]
    pub org: Option<String>,
}

/// A unified subject reference for humans, service accounts, devices, and workloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subject {
    pub id: String,
    pub realm_id: String,
    pub kind: SubjectKind,
    pub display: Option<String>,
    #[serde(default)]
    pub identifiers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    User,
    ServiceAccount,
    Device,
    Workload,
}

impl Subject {
    pub fn stable_key(&self) -> String {
        format!("{}:{}:{}", self.realm_id, self.kind.as_str(), self.id)
    }

    pub fn from_user(user: &User) -> Self {
        let mut identifiers = BTreeMap::new();
        if let Some(email) = &user.email {
            identifiers.insert("email".to_string(), email.clone());
        }
        Self {
            id: user.id.clone(),
            realm_id: user.realm_id.clone(),
            kind: SubjectKind::User,
            display: user.display_name.clone().or_else(|| user.email.clone()),
            identifiers,
        }
    }

    pub fn from_service_account(service_account: &ServiceAccount) -> Self {
        let mut identifiers = BTreeMap::new();
        identifiers.insert("client_id".to_string(), service_account.client_id.clone());
        Self {
            id: service_account.id.clone(),
            realm_id: service_account.realm_id.clone(),
            kind: SubjectKind::ServiceAccount,
            display: service_account.description.clone(),
            identifiers,
        }
    }

    pub fn from_device(device: &Device) -> Self {
        let mut identifiers = BTreeMap::new();
        identifiers.insert("user_id".to_string(), device.user_id.clone());
        identifiers.insert("device_type".to_string(), device.device_type.clone());
        Self {
            id: device.id.clone(),
            realm_id: device.realm_id.clone(),
            kind: SubjectKind::Device,
            display: device.device_name.clone(),
            identifiers,
        }
    }

    pub fn from_workload(workload: &WorkloadIdentity) -> Self {
        let mut identifiers = BTreeMap::new();
        identifiers.insert("spiffe_id".to_string(), workload.spiffe_id.clone());
        identifiers.insert("trust_domain".to_string(), workload.trust_domain.clone());
        Self {
            id: workload.id.clone(),
            realm_id: workload.realm_id.clone(),
            kind: SubjectKind::Workload,
            display: workload.description.clone(),
            identifiers,
        }
    }
}

impl SubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service_account",
            Self::Device => "device",
            Self::Workload => "workload",
        }
    }
}

#[cfg(test)]
#[path = "subject/subject_tests.rs"]
mod subject_tests;
