use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthResourceServerConfig {
    pub audience: String,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub introspection_client_ids: Vec<String>,
    /// Clients explicitly allowed to exchange access tokens targeted to this
    /// audience. Defaults to an empty allowlist (no cross-client exchange).
    #[serde(default)]
    pub token_exchange_requester_client_ids: Vec<String>,
    #[serde(default)]
    pub require_sender_constraint: bool,
    #[serde(default)]
    pub high_risk: bool,
}

impl OAuthResourceServerConfig {
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if self.audience.trim().is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} OAuth resource server audience must not be empty"
                ),
            });
        }
        let mut seen_resources = std::collections::HashSet::new();
        for resource in &self.resources {
            if resource.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty resource indicator",
                        self.audience
                    ),
                });
            }
            if !seen_resources.insert(resource) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has duplicate resource indicator {resource}",
                        self.audience
                    ),
                });
            }
        }
        for scope in &self.scopes {
            if scope.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty scope",
                        self.audience
                    ),
                });
            }
        }
        let mut seen_clients = std::collections::HashSet::new();
        for client_id in &self.introspection_client_ids {
            if client_id.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty introspection client id",
                        self.audience
                    ),
                });
            }
            if !seen_clients.insert(client_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has duplicate introspection client id {client_id}",
                        self.audience
                    ),
                });
            }
        }
        Ok(())
    }
}
