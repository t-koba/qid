//! Configuration loading, merging and validation.

use super::*;

impl QidConfig {
    /// Load configuration from a file path.
    ///
    /// Supported formats: TOML, YAML.
    pub fn from_file(path: &str) -> QidResult<Self> {
        Self::from_files([PathBuf::from(path)])
    }

    /// Load configuration from one or more file paths.
    ///
    /// Earlier files and includes provide defaults; later files override them.
    pub fn from_files<I, P>(paths: I) -> QidResult<Self>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut ordered_paths = Vec::new();
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();
        for path in paths {
            collect_config_paths(
                path.as_ref(),
                &mut ordered_paths,
                &mut visiting,
                &mut visited,
            )?;
        }
        if ordered_paths.is_empty() {
            return Err(QidError::Config {
                message: "at least one config file must be provided".to_string(),
            });
        }

        let mut figment = Figment::new();
        for path in &ordered_paths {
            figment = merge_config_file(figment, path)?;
        }
        let figment = figment.merge(Env::prefixed("QID_").split("__"));

        let config: QidConfig = figment.extract().map_err(|e| QidError::Config {
            message: format!("failed to load config: {e}"),
        })?;

        config.validate()?;
        Ok(config)
    }

    /// Resolve VC references by exact keyring name, with dedicated realm ownership.
    pub fn validate_vc_issuer_keys(&self) -> QidResult<()> {
        for realm in &self.realms {
            let vc = &realm.protocols.vc;
            for (name, target) in [
                ("credential_audience", &vc.credential_audience),
                ("status_audience", &vc.status_audience),
            ] {
                if target
                    .as_ref()
                    .is_some_and(|value| value.is_empty() || value.chars().any(char::is_whitespace))
                {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} VC {name} must be nonempty and contain no whitespace",
                            realm.id
                        ),
                    });
                }
            }
            let Some(reference) = vc.issuer_key_ref.as_deref() else {
                continue;
            };
            if !is_secure_https_url(&realm.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} VC issuer must be an HTTPS URL without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            let mut matches = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| key.name == reference);
            let key = matches.next();
            if reference.trim().is_empty()
                || matches.next().is_some()
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:vc_issuer"]
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} issuer_key_ref must name exactly one dedicated other:vc_issuer keyring owned by that realm",
                        realm.id
                    ),
                });
            }
            if self
                .realms
                .iter()
                .filter(|other| other.issuer == realm.issuer)
                .count()
                != 1
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} VC issuer must uniquely identify its realm",
                        realm.id
                    ),
                });
            }
        }
        if self
            .realms
            .iter()
            .any(|realm| realm.protocols.vc.issuer_key_ref.is_some())
            && self
                .crypto
                .keyrings
                .iter()
                .find(|key| key.purposes.iter().any(|purpose| purpose == "oidc_token"))
                .is_none_or(|key| key.realm_id.is_some())
        {
            return Err(QidError::Config {
                message: "VC issuer keys require a deployment-level oidc_token keyring for deployment signing".to_string(),
            });
        }
        Ok(())
    }

    /// Resolve OID4VP verifier references to dedicated realm-owned keyrings.
    ///
    /// Disabled verifier blocks are ignored so existing configs keep loading
    /// unchanged. An enabled block requires its own field validation plus:
    /// the trusted issuer realm exists with an HTTPS issuer, the verifier
    /// key reference names exactly one dedicated `other:vc_verifier`
    /// keyring owned by that realm (never shared with `other:vc_issuer`
    /// and never shared across realms), every `other:vc_verifier` keyring
    /// is referenced by exactly one enabled verifier realm, the request
    /// audience differs from the VC credential/status audiences, and a
    /// deployment-level `oidc_token` keyring signs the bearer tokens.
    pub fn validate_vc_verifier_keys(&self) -> QidResult<()> {
        let mut references = HashSet::new();
        let mut any_enabled = false;
        for realm in &self.realms {
            let verifier = &realm.protocols.vc.verifier;
            if !verifier.enabled {
                continue;
            }
            any_enabled = true;
            verifier.validate(&realm.id)?;
            let issuer_realm_id = verifier.issuer_realm_id.as_deref().unwrap_or_default();
            let Some(issuer_realm) = self.realms.iter().find(|r| r.id == issuer_realm_id) else {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer_realm_id must name an existing realm",
                        realm.id
                    ),
                });
            };
            if !is_secure_https_url(&issuer_realm.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer realm must have an HTTPS issuer without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            if issuer_realm.protocols.vc.issuer_key_ref.is_none() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier issuer realm must have a dedicated VC issuer keyring",
                        realm.id
                    ),
                });
            }
            if !is_secure_https_url(&self.server.public_base_url) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier requires an HTTPS server.public_base_url without credentials, query, or fragment",
                        realm.id
                    ),
                });
            }
            let expected_vct = protocol::oid4vci_dc_sd_jwt_vct(&self.server.public_base_url);
            if verifier.vct.as_deref() != Some(expected_vct.as_str()) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier vct must match qid's configured dc+sd-jwt Type Metadata URL",
                        realm.id
                    ),
                });
            }
            let reference = verifier.verifier_key_ref.as_deref().unwrap_or_default();
            if reference.trim().is_empty() || !references.insert(reference) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier_key_ref must name exactly one dedicated realm-owned other:vc_verifier keyring; references cannot be shared",
                        realm.id
                    ),
                });
            }
            let mut matches = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| key.name == reference);
            let key = matches.next();
            if matches.next().is_some()
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:vc_verifier"]
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} verifier_key_ref must name exactly one dedicated other:vc_verifier keyring owned by that realm",
                        realm.id
                    ),
                });
            }
            for (name, target) in [
                (
                    "credential_audience",
                    &realm.protocols.vc.credential_audience,
                ),
                ("status_audience", &realm.protocols.vc.status_audience),
            ] {
                if let (Some(configured), Some(requested)) =
                    (target.as_deref(), verifier.request_audience.as_deref())
                    && configured == requested
                {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} verifier request_audience must differ from VC {name}",
                            realm.id
                        ),
                    });
                }
            }
        }
        if self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:vc_verifier")
                && !references.contains(key.name.as_str())
        }) {
            return Err(QidError::Config {
                message: "every other:vc_verifier keyring must be referenced by exactly one enabled verifier realm".to_string(),
            });
        }
        if any_enabled
            && self
                .crypto
                .keyrings
                .iter()
                .find(|key| key.purposes.iter().any(|purpose| purpose == "oidc_token"))
                .is_none_or(|key| key.realm_id.is_some())
        {
            return Err(QidError::Config {
                message: "VC verifier keys require a deployment-level oidc_token keyring for deployment signing".to_string(),
            });
        }
        Ok(())
    }

    /// Bind workload CAs to dedicated local realm-owned ES256 keyrings.
    pub fn validate_workload_ca_keys(&self) -> QidResult<()> {
        let has_workload_ca = self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:workload_ca")
        });
        if !matches!(self.profile, DeploymentProfile::Workload) {
            if has_workload_ca {
                return Err(QidError::Config {
                    message: "other:workload_ca keyrings may only be configured with the workload profile".into(),
                });
            }
            return Ok(());
        }
        let mut references = HashSet::new();
        for realm in &self.realms {
            let reference = realm.protocols.workload.workload_ca_key_ref.as_deref();
            let mut keys = self
                .crypto
                .keyrings
                .iter()
                .filter(|key| Some(key.name.as_str()) == reference);
            let key = keys.next();
            if reference.is_none_or(|name| name.trim().is_empty() || !references.insert(name))
                || keys.next().is_some()
                || self.crypto.default_alg != "ES256"
                || key.is_none_or(|key| {
                    key.realm_id.as_deref() != Some(&realm.id)
                        || key.purposes != ["other:workload_ca"]
                        || key.signer.r#type != "local"
                        || key.signer.uri.is_some()
                        || key.signer.public_jwk.is_some()
                })
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} workload_ca_key_ref must name exactly one dedicated realm-owned local ES256 other:workload_ca keyring; references cannot be shared",
                        realm.id
                    ),
                });
            }
        }
        if self.crypto.keyrings.iter().any(|key| {
            key.purposes
                .iter()
                .any(|purpose| purpose == "other:workload_ca")
                && !references.contains(key.name.as_str())
        }) {
            return Err(QidError::Config {
                message: "every other:workload_ca keyring must be referenced by exactly one workload realm".into(),
            });
        }
        if !self.crypto.keyrings.iter().any(|key| {
            key.realm_id.is_none() && key.purposes.iter().any(|purpose| purpose == "oidc_token")
        }) {
            return Err(QidError::Config {
                message:
                    "workload CA keys require a deployment-level oidc_token keyring for JWT signing"
                        .into(),
            });
        }
        Ok(())
    }

    /// Validate the configuration.
    pub fn validate(&self) -> QidResult<()> {
        if self.realms.is_empty() {
            return Err(QidError::Config {
                message: "at least one realm must be configured".to_string(),
            });
        }

        self.validate_vc_issuer_keys()?;
        self.validate_vc_verifier_keys()?;
        self.validate_workload_ca_keys()?;
        let mut seen_ids = std::collections::HashSet::new();
        // Static IDs may repeat across realms, but CIMD IDs must be globally unambiguous.
        let mut reserved_ids: HashSet<_> = self
            .realms
            .iter()
            .flat_map(|realm| realm.clients.iter().map(|client| &client.client_id))
            .collect();
        let mut seen_registration_audiences = std::collections::HashSet::new();
        for realm in &self.realms {
            if !seen_ids.insert(&realm.id) {
                return Err(QidError::Config {
                    message: format!("duplicate realm id: {}", realm.id),
                });
            }
            realm.validate()?;
            for (index, policy) in realm.protocols.oauth.cimd_clients.iter().enumerate() {
                policy.validate(realm, index)?;
                if !reserved_ids.insert(&policy.client_id) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} protocols.oauth.cimd_clients[{index}]: duplicate CIMD or static client_id collision",
                            realm.id
                        ),
                    });
                }
            }
            if let Some(boundary) = realm.protocols.oauth.cimd_boundary.as_ref() {
                boundary.validate(realm)?;
            }
            if realm.authentication.mfa.sms_recovery.enabled
                && (!is_secure_https_url(&self.server.public_base_url)
                    || self.server.notification.is_none()
                    || self.realms.iter().any(|r| {
                        r.sessions.browser.cookie_name == SMS_RECOVERY_BINDING_COOKIE_NAME
                    }))
            {
                return Err(QidError::Config { message: "SMS recovery requires server.notification, a credential/query/fragment-free HTTPS public_base_url and a non-reserved session cookie".into() });
            }
            if realm.authentication.email_magic_link.enabled {
                if !is_secure_https_url(&self.server.public_base_url)
                    || self.server.notification.is_none()
                {
                    return Err(QidError::Config { message: "authentication.email_magic_link.enabled requires server.notification and an HTTPS server.public_base_url without credentials, query or fragment".into() });
                }
                if self.realms.iter().any(|candidate| {
                    candidate.sessions.browser.cookie_name == EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME
                }) {
                    return Err(QidError::Config {
                        message:
                            "browser session cookie name is reserved for email magic link binding"
                                .into(),
                    });
                }
            }
            for registration in &realm.pep_registrations.registrations {
                let Some(audience) = registration.audience.as_ref() else {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} must declare audience",
                            realm.id, registration.name
                        ),
                    });
                };
                if !seen_registration_audiences.insert(audience.clone()) {
                    return Err(QidError::Config {
                        message: format!("duplicate PEP registration audience: {audience}"),
                    });
                }
            }
        }
        self.server.validate()?;
        self.storage.validate()?;
        validate_multi_realm_issuer_routes(self)?;
        validate_person_server_issuer_uniqueness(self)?;
        self.admin.validate()?;
        self.crypto.validate()?;
        self.ops.validate()?;
        self.profile.validate_config(self)?;
        validation::validate_directory_providers(self)?;
        self.observability.tracing.validate()?;
        validate_metrics_listen(&self.observability)?;
        validate_observability_log_format(&self.observability)?;

        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ConfigIncludeManifest {
    #[serde(default)]
    include: Vec<String>,
}

fn collect_config_paths(
    path: &Path,
    ordered_paths: &mut Vec<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
    visited: &mut HashSet<PathBuf>,
) -> QidResult<()> {
    let canonical = std::fs::canonicalize(path).map_err(|error| QidError::Config {
        message: format!("failed to resolve config path {}: {error}", path.display()),
    })?;
    if visited.contains(&canonical) {
        return Ok(());
    }
    if !visiting.insert(canonical.clone()) {
        return Err(QidError::Config {
            message: format!("config include cycle detected at {}", canonical.display()),
        });
    }
    let manifest = load_include_manifest(&canonical)?;
    let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
    for include in manifest.include {
        let include_path = PathBuf::from(&include);
        let resolved = if include_path.is_absolute() {
            include_path
        } else {
            base_dir.join(include_path)
        };
        collect_config_paths(&resolved, ordered_paths, visiting, visited)?;
    }
    visiting.remove(&canonical);
    visited.insert(canonical.clone());
    ordered_paths.push(canonical);
    Ok(())
}

fn load_include_manifest(path: &Path) -> QidResult<ConfigIncludeManifest> {
    let figment = merge_config_file(Figment::new(), path)?;
    figment.extract().map_err(|error| QidError::Config {
        message: format!(
            "failed to read config includes from {}: {error}",
            path.display()
        ),
    })
}

fn merge_config_file(figment: Figment, path: &Path) -> QidResult<Figment> {
    let Some(path_str) = path.to_str() else {
        return Err(QidError::Config {
            message: format!("config path is not valid UTF-8: {}", path.display()),
        });
    };
    if path_str.ends_with(".yaml") || path_str.ends_with(".yml") {
        Ok(figment.merge(Yaml::file(path_str)))
    } else if path_str.ends_with(".toml") {
        Ok(figment.merge(Toml::file(path_str)))
    } else {
        Err(QidError::Config {
            message: format!(
                "unsupported config file format: {path_str} (expected .yaml, .yml, or .toml)"
            ),
        })
    }
}
