//! Client authentication and assertion validation at the token endpoint.

use super::*;

pub(crate) struct ValidatedJwtBearerAssertion {
    pub(super) subject: String,
    pub(super) issuer: String,
    pub(super) cnf: Option<serde_json::Value>,
}

pub(crate) fn validate_jwt_bearer_assertion<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    expected_audiences: &[&str],
    assertion: &str,
    now: u64,
) -> QidResult<ValidatedJwtBearerAssertion> {
    let (header, claims) = parse_jwt_unverified(assertion)?;
    verify_registered_jwk_signature(assertion, &header, &client.jwks, "jwt bearer assertion")?;
    let assertion_issuer =
        json_string_claim(&claims, "iss").ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing iss claim".to_string(),
        })?;
    if assertion_issuer != client.client_id {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion issuer is not a registered client".to_string(),
        });
    }
    let subject = json_string_claim(&claims, "sub")
        .filter(|sub| !sub.trim().is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing sub claim".to_string(),
        })?;
    if !json_audience_matches(claims.get("aud"), expected_audiences) {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion audience mismatch".to_string(),
        });
    }
    let exp = claims
        .get("exp")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing exp claim".to_string(),
        })?;
    if exp <= now {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion has expired".to_string(),
        });
    }
    if let Some(nbf) = claims.get("nbf").and_then(|value| value.as_u64())
        && nbf > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion is not yet valid".to_string(),
        });
    }
    if let Some(iat) = claims.get("iat").and_then(|value| value.as_u64())
        && iat > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion iat is in the future".to_string(),
        });
    }
    let jti = json_string_claim(&claims, "jti").ok_or_else(|| QidError::Unauthorized {
        message: "jwt bearer assertion missing jti claim".to_string(),
    })?;
    state.assertion_replay_cache.record_assertion_jti(
        qid_core::cache::ASSERTION_SCOPE_OAUTH_JWT_BEARER,
        &client.client_id,
        &jti,
        exp,
        now,
        "jwt bearer assertion jti already used (replay detected)",
    )?;
    let cnf = claims.get("cnf").cloned();
    Ok(ValidatedJwtBearerAssertion {
        subject,
        issuer: assertion_issuer,
        cnf,
    })
}

pub(crate) fn json_string_claim(claims: &serde_json::Value, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
}

pub(crate) fn json_audience_matches(aud: Option<&serde_json::Value>, expected: &[&str]) -> bool {
    match aud {
        Some(serde_json::Value::String(value)) => expected.contains(&value.as_str()),
        Some(serde_json::Value::Array(values)) => values.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|value| expected.contains(&value))
        }),
        _ => false,
    }
}

#[derive(Debug)]
pub(crate) struct BasicClientAuth {
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
}

pub(crate) fn extract_basic_client_auth(headers: &HeaderMap) -> QidResult<Option<BasicClientAuth>> {
    let Some(value) = qid_http::sole_header_value(headers, &AUTHORIZATION)? else {
        return Ok(None);
    };
    let Some(encoded) = qid_http::basic_credentials(value) else {
        return Ok(None);
    };
    let Ok(decoded) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)
    else {
        return Ok(None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let Some((client_id, client_secret)) = text.split_once(':') else {
        return Ok(None);
    };
    let (Some(client_id), Some(client_secret)) = (
        decode_basic_credential_component(client_id),
        decode_basic_credential_component(client_secret),
    ) else {
        return Ok(None);
    };
    Ok(Some(BasicClientAuth {
        client_id,
        client_secret,
    }))
}

pub(crate) fn verify_client_secret(
    client: &Client,
    presented_secret: Option<&str>,
) -> QidResult<()> {
    let presented_secret = presented_secret.ok_or_else(|| QidError::Unauthorized {
        message: "client_secret is required".to_string(),
    })?;
    if presented_secret.is_empty() {
        return Err(QidError::Unauthorized {
            message: "client_secret is required".to_string(),
        });
    }
    let expected_hash =
        client
            .client_secret_hash
            .as_deref()
            .ok_or_else(|| QidError::Unauthorized {
                message: "client secret is not configured".to_string(),
            })?;
    let presented_hash = qid_core::util::client_secret_hash(presented_secret);
    if !qid_core::util::constant_time_eq(expected_hash, &presented_hash) {
        return Err(QidError::Unauthorized {
            message: "invalid client_secret".to_string(),
        });
    }
    Ok(())
}

/// Certificate metadata is collected only when a realm enables mTLS; the
/// client's own realm is enforced with its authentication method.
pub(crate) fn extract_mtls_client_thumbprint<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
) -> QidResult<Option<String>> {
    if state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oauth.mtls.enabled)
    {
        crate::mtls::extract_mtls_x5t_s256(headers, state)
    } else {
        Ok(None)
    }
}

/// Credentials presented at a client-authenticated OAuth endpoint. The
/// token, device authorization, revocation and introspection endpoints
/// resolve the same precedence here; grant-specific checks stay at their
/// endpoints.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientCredentials<'a> {
    pub(crate) client_assertion: Option<&'a str>,
    pub(crate) asserted_client_id: Option<&'a str>,
    pub(crate) basic: Option<&'a BasicClientAuth>,
    pub(crate) form_client_secret: Option<&'a str>,
    pub(crate) mtls_x5t_s256: Option<&'a str>,
}

impl<'a> ClientCredentials<'a> {
    /// A JWT assertion outranks Basic, which outranks the form `client_id`.
    pub(crate) fn routed_client_id(&self, form_client_id: Option<&'a str>) -> Option<&'a str> {
        self.asserted_client_id
            .or_else(|| self.basic.map(|auth| auth.client_id.as_str()))
            .or(form_client_id)
    }

    /// Refuse a request presenting both Basic and form-secret credentials.
    /// The token endpoint applies a wider combination check in its own
    /// error shape; the other endpoints share this refusal.
    pub(crate) fn ensure_single_client_auth_method(&self) -> QidResult<()> {
        if self.basic.is_some() && self.form_client_secret.is_some() {
            return Err(QidError::Unauthorized {
                message: "multiple client authentication methods are not allowed".to_string(),
            });
        }
        Ok(())
    }

    /// A trusted certificate binds an issued token but does not replace the
    /// client's configured client-authentication method.
    pub(crate) fn used_auth_method<'c>(&self, client: &'c Client) -> &'c str {
        if self.asserted_client_id.is_some() {
            "private_key_jwt"
        } else if self.basic.is_some() {
            "client_secret_basic"
        } else if self.form_client_secret.is_some() {
            "client_secret_post"
        } else if self.mtls_x5t_s256.is_some()
            && matches!(
                client.token_endpoint_auth_method.as_str(),
                "tls_client_auth" | "self_signed_tls_client_auth"
            )
        {
            client.token_endpoint_auth_method.as_str()
        } else {
            "none"
        }
    }
}

pub(crate) fn client_assertion_client_id(
    assertion: Option<&str>,
    assertion_type: Option<&str>,
) -> QidResult<Option<String>> {
    const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let Some(assertion) = assertion else {
        return Ok(None);
    };
    if assertion_type.unwrap_or(JWT_BEARER) != JWT_BEARER {
        return Ok(None);
    }
    Ok(Some(crate::dpop::extract_client_id_from_assertion(
        assertion,
    )?))
}

/// A stronger credential identifies the client; the form `client_id` is only
/// routing data and must not redirect its grant or authorization request.
pub(crate) fn reject_client_id_mismatch(
    authenticated_client_id: &str,
    form_client_id: Option<&str>,
) -> QidResult<()> {
    if form_client_id.is_some_and(|form| form != authenticated_client_id) {
        return Err(QidError::Unauthorized {
            message: "authenticated client does not match request client_id".to_string(),
        });
    }
    Ok(())
}

/// Verify the method a client is registered for at either OAuth endpoint.
pub(crate) fn validate_client_authentication<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    credentials: &ClientCredentials<'_>,
) -> QidResult<()> {
    let used_auth_method = credentials.used_auth_method(client);
    let realm_config = oauth_realm_config(state, &client.realm_id)?;
    if credentials.mtls_x5t_s256.is_some() && !realm_config.protocols.oauth.mtls.enabled {
        return Err(QidError::BadRequest {
            message: "mTLS is disabled for client realm".to_string(),
        });
    }
    match client.client_type {
        ClientType::Public => {
            if client.token_endpoint_auth_method != "none" || used_auth_method != "none" {
                return Err(QidError::Unauthorized {
                    message: "public client must not use confidential authentication".to_string(),
                });
            }
        }
        ClientType::Confidential => {
            let expected = client.token_endpoint_auth_method.as_str();
            if expected != used_auth_method {
                return Err(QidError::Unauthorized {
                    message: format!("confidential client must authenticate with {expected}"),
                });
            }
            if matches!(expected, "client_secret_basic" | "client_secret_post") {
                let presented_secret = if expected == "client_secret_basic" {
                    credentials.basic.map(|auth| auth.client_secret.as_str())
                } else {
                    credentials.form_client_secret
                };
                verify_client_secret(client, presented_secret)?;
            }
            if matches!(expected, "tls_client_auth" | "self_signed_tls_client_auth") {
                verify_mtls_thumbprint(client, credentials.mtls_x5t_s256)?;
            }
            if expected == "private_key_jwt" {
                if !realm_config.protocols.oauth.private_key_jwt.enabled {
                    return Err(QidError::BadRequest {
                        message: "private_key_jwt is disabled for client realm".to_string(),
                    });
                }
                let assertion =
                    credentials
                        .client_assertion
                        .ok_or_else(|| QidError::Unauthorized {
                            message: "client_assertion is required".to_string(),
                        })?;
                crate::dpop::extract_private_key_jwt(
                    assertion,
                    &client.client_id,
                    &realm_config.issuer,
                    &client.jwks,
                    &state.assertion_replay_cache,
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_mtls_thumbprint(
    client: &Client,
    presented_thumbprint: Option<&str>,
) -> QidResult<()> {
    let presented_thumbprint = presented_thumbprint.ok_or_else(|| QidError::Unauthorized {
        message: "mTLS client certificate is required".to_string(),
    })?;
    if client.mtls_certificate_thumbprints.is_empty() {
        return Err(QidError::Unauthorized {
            message: "mTLS certificate thumbprint is not configured".to_string(),
        });
    }
    if !client
        .mtls_certificate_thumbprints
        .iter()
        .any(|expected| qid_core::util::constant_time_eq(expected, presented_thumbprint))
    {
        return Err(QidError::Unauthorized {
            message: "mTLS certificate thumbprint is not allowed".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_client_auth_method<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    credentials: &ClientCredentials<'_>,
) -> Result<(), TokenEndpointError> {
    if client.client_id.is_empty() {
        return Err(TokenEndpointError::InvalidRequest(QidError::BadRequest {
            message: "client_id required".to_string(),
        }));
    }
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == &req.grant_type)
    {
        return Err(TokenEndpointError::UnauthorizedClient(
            QidError::Unauthorized {
                message: "grant type not allowed for client".to_string(),
            },
        ));
    }
    let multiple_methods = (credentials.basic.is_some() && req.client_secret.is_some())
        || req.client_assertion.is_some()
            && (credentials.basic.is_some()
                || req.client_secret.is_some()
                || credentials.mtls_x5t_s256.is_some());
    if multiple_methods {
        return Err(TokenEndpointError::InvalidRequest(QidError::BadRequest {
            message: "multiple client authentication methods are not allowed".to_string(),
        }));
    }
    if req.client_assertion.is_some() && client.token_endpoint_auth_method != "private_key_jwt" {
        return Err(TokenEndpointError::InvalidClient(QidError::Unauthorized {
            message: "invalid client assertion authentication".to_string(),
        }));
    }
    validate_client_authentication(state, client, credentials)
        .map_err(TokenEndpointError::InvalidClient)
}

/// Validate OAuth SAML inputs only against the issuer-bound inbound federation trust
/// configured for this realm. The verifier never uses assertion KeyInfo as trust.
pub(crate) fn validate_oauth_saml_bearer_assertion<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    xml: &str,
    expected_audiences: &[&str],
    expected_recipient: &str,
    clock_skew_seconds: u64,
) -> QidResult<qid_saml::SamlBearerAssertion> {
    let realm_config = oauth_realm_config(state, realm_id)?;
    let federation = &realm_config.protocols.federation;
    if !federation.enabled {
        return Err(QidError::Unauthorized {
            message: "OAuth SAML assertions require enabled inbound federation trust".into(),
        });
    }

    let providers = federation.inbound_providers.iter().filter(|provider| {
        provider.enabled
            && provider.kind == "saml"
            && !provider.saml_signing_certificates.is_empty()
    });
    let mut attempted = false;
    let mut last_error = None;
    for provider in providers {
        attempted = true;
        match qid_saml::validate_saml_bearer_assertion(
            xml,
            expected_audiences,
            expected_recipient,
            qid_core::util::now_seconds(),
            clock_skew_seconds,
            &provider.saml_signing_certificates,
        ) {
            Ok(assertion) if assertion.issuer == provider.issuer => {
                state.assertion_replay_cache.record_replay_key(
                    &format!(
                        "oauth-saml:{}:{}:{}",
                        realm_id, provider.issuer, assertion.assertion_id
                    ),
                    assertion.expires_at.saturating_add(clock_skew_seconds),
                    qid_core::util::now_seconds(),
                    "SAML assertion ID already used (replay detected)",
                )?;
                return Ok(assertion);
            }
            Ok(_) => {
                last_error = Some(QidError::Unauthorized {
                    message: "verified SAML assertion issuer does not match configured provider"
                        .into(),
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    if !attempted {
        return Err(QidError::Unauthorized {
            message: "no enabled inbound SAML provider with signing certificates is configured"
                .into(),
        });
    }
    Err(last_error.unwrap_or_else(|| QidError::Unauthorized {
        message: "SAML assertion does not match configured inbound provider trust".into(),
    }))
}

pub(crate) fn token_endpoint_url_for_realm<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> String {
    let issuer = state
        .realm(realm_id)
        .map(|r| r.issuer.clone().trim_end_matches('/').to_string())
        .unwrap_or_else(|| state.plan.public_base_url.trim_end_matches('/').to_string());
    format!("{issuer}{}", state.paths.token)
}

/// Resolve the pairwise `sub` override for a client, if it uses pairwise
/// subjects. Issuance requires both the realm secret and a trusted sector
/// binding that matches the client metadata.
pub(crate) fn pairwise_sub_override(
    realm: &qid_core::config::RealmConfig,
    client: &Client,
    user_id: &str,
) -> QidResult<Option<String>> {
    let Some(sector) =
        crate::endpoints::trusted_pairwise_sector(realm, client).map_err(|reason| {
            QidError::PublicConfig {
                message: format!("realm {}: {reason}", realm.id),
            }
        })?
    else {
        return Ok(None);
    };
    let secret = realm
        .pairwise_subject_secret
        .as_ref()
        .ok_or_else(|| QidError::PublicConfig {
            message: format!(
                "realm {} pairwise_subject_secret is required for pairwise subject_type",
                realm.id
            ),
        })?;
    if secret.as_bytes().len() < qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES {
        return Err(QidError::PublicConfig {
            message: format!(
                "realm {} pairwise_subject_secret must be at least {} bytes",
                realm.id,
                qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
            ),
        });
    }
    Ok(Some(qid_core::compute_pairwise_sub(
        user_id,
        sector,
        &realm.issuer,
        secret.as_bytes(),
    )))
}

/// Retain the pairwise identity established by a grant after validating the
/// current registration. Missing or unexpected stored subjects fail closed.
pub(crate) fn issued_pairwise_subject(
    realm: &qid_core::config::RealmConfig,
    client: &Client,
    user_id: &str,
    issued_subject: Option<&str>,
) -> QidResult<Option<String>> {
    match (
        pairwise_sub_override(realm, client, user_id)?,
        issued_subject,
    ) {
        (Some(_), Some(subject)) => Ok(Some(subject.to_string())),
        (Some(_), None) => Err(QidError::Unauthorized {
            message: "pairwise subject is missing from token state".to_string(),
        }),
        (None, Some(_)) => Err(QidError::Unauthorized {
            message: "stored pairwise subject no longer matches client".to_string(),
        }),
        (None, None) => Ok(None),
    }
}

pub(crate) fn oauth_realm_config<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: &str,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {realm_id} not found for OAuth client"),
        })
}

/// Decrypt an encrypted SAML assertion if the XML contains
/// `<saml:EncryptedAssertion>`.  Returns the original XML if it is
/// not encrypted.
pub(crate) fn decrypt_encrypted_saml_assertion<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    xml: &str,
) -> QidResult<String> {
    if !xml.contains("EncryptedAssertion") {
        return Ok(xml.to_string());
    }
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {realm_id} not configured for SAML decryption"),
        })?;
    let Some(key_path) = realm_config
        .protocols
        .saml
        .idp_encryption_key_pem_path
        .as_deref()
    else {
        return Err(QidError::Unauthorized {
            message: "encrypted SAML assertions are not supported without a configured key"
                .to_string(),
        });
    };
    // Spend one attempt after detecting encrypted input and confirming the
    // configured key path, before key I/O or encrypted XML parsing.
    crate::endpoints::saml_decrypt_limit::enforce(state, realm_id, &realm_config.protocols.saml)?;
    let key_pem = std::fs::read(key_path).map_err(|e| QidError::Config {
        message: format!("failed to read IdP encryption key at {key_path}: {e}"),
    })?;
    qid_saml::decrypt_saml_response(xml, &key_pem)
}

pub(crate) async fn infer_authorization_code_client_id<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
) -> QidResult<Option<String>> {
    let Some(code) = req.code.as_deref() else {
        return Ok(None);
    };
    let code_hash = qid_core::util::sha256_base64url(code);
    Ok(state
        .repo
        .get_authorization_code(&code_hash)
        .await?
        .map(|code| code.client_id))
}

pub(super) fn oauth_jwt_subject_id(realm_id: &str, issuer: &str, subject: &str) -> String {
    let tuple = serde_json::json!([realm_id, issuer, subject]).to_string();
    let mut encoded = b"qid:oauth:jwt-subject:v1\0".to_vec();
    encoded.extend_from_slice(tuple.as_bytes());
    format!("jwt:v1:{}", qid_core::util::sha256_base64url(encoded))
}
