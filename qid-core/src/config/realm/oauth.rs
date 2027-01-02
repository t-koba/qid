use super::super::*;

impl RealmConfig {
    pub(super) fn validate_oauth(&self) -> QidResult<()> {
        self.protocols.oauth.validate(&self.id)?;
        if self.protocols.oauth.identity_chaining.enabled
            && !self
                .protocols
                .oauth
                .identity_chaining
                .destinations
                .is_empty()
            && self.pairwise_subject_secret.is_none()
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.oauth.identity_chaining destinations require pairwise_subject_secret",
                    self.id
                ),
            });
        }
        // Audiences and resource indicators share one identifier space:
        // discovery resolves a bare identifier against both, so an
        // identifier claimed as one server's resource and another's
        // audience would resolve to different servers per surface.
        let mut seen_resource_server_identifiers = std::collections::HashSet::new();
        for resource_server in &self.protocols.oauth.resource_servers {
            resource_server.validate(&self.id)?;
            if !seen_resource_server_identifiers.insert(&resource_server.audience) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate OAuth resource server audience: {}",
                        self.id, resource_server.audience
                    ),
                });
            }
            for resource in &resource_server.resources {
                if !seen_resource_server_identifiers.insert(resource) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} has duplicate OAuth resource indicator: {resource}",
                            self.id
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_clients(&self) -> QidResult<()> {
        let mut seen_client_ids = std::collections::HashSet::new();
        let mut seen_registration_ids = std::collections::HashSet::new();
        for client in &self.clients {
            client.validate(&self.id)?;
            if !seen_client_ids.insert(&client.client_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate static client_id: {}",
                        self.id, client.client_id
                    ),
                });
            }
            let registration_id = client.registration_id(&self.id);
            if !seen_registration_ids.insert(registration_id.clone()) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate static client registration id: {}",
                        self.id, registration_id
                    ),
                });
            }
        }
        Ok(())
    }

    pub(super) fn validate_pep_registrations(&self) -> QidResult<()> {
        let mut seen_registration_names = std::collections::HashSet::new();
        for registration in &self.pep_registrations.registrations {
            if !seen_registration_names.insert(&registration.name) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate PEP registration: {}",
                        self.id, registration.name
                    ),
                });
            }
            if !matches!(registration.decision.fail_policy.as_str(), "deny" | "allow") {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} decision.fail_policy must be deny or allow",
                        self.id, registration.name
                    ),
                });
            }
            registration
                .assertion
                .validate(&self.id, &registration.name)?;
            registration.auth.validate(&self.id, &registration.name)?;
            if !matches!(registration.auth.active_method, PepAuthMethod::BearerJwt) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} auth.active_method is not implemented",
                        self.id, registration.name
                    ),
                });
            }
            let mut seen_capabilities = std::collections::HashSet::new();
            for capability in &registration.capabilities {
                if capability.effect.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} capability effect must not be empty",
                            self.id, registration.name
                        ),
                    });
                }
                if !seen_capabilities.insert(capability.effect.as_str()) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} has duplicate capability effect {}",
                            self.id, registration.name, capability.effect
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}
