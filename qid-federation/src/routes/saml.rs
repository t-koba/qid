use axum::{
    Json,
    extract::{Form, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::Engine;
use qid_core::{QidError, state::SharedState, util};
use qid_storage::prelude::*;
use roxmltree::{Document, Node};
use std::sync::Arc;

use crate::{ExternalIdentityClaims, HomeRealmDiscoveryRequest, InboundIdentityProvider};

use super::{
    SamlAcsForm, broker_login_error_response, broker_login_plan_error_response,
    exec_broker_login_plan, plan_broker_login, providers_from_config,
};

const SAML_PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

pub async fn saml_inbound_acs<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Form(form): Form<SamlAcsForm>,
) -> Response {
    let realm_config = match state.config.realms.iter().find(|r| r.id == realm) {
        Some(cfg) => cfg,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm_not_found"})),
            )
                .into_response();
        }
    };
    if !realm_config.protocols.federation.enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "federation_disabled"})),
        )
            .into_response();
    }
    let providers = providers_from_config(&realm_config.protocols.federation.inbound_providers);
    let saml_response_xml = match &form.saml_response {
        Some(raw) => match base64::engine::general_purpose::STANDARD.decode(raw) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(xml) => xml,
                Err(_) => {
                    return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid_saml_response", "message": "SAMLResponse is not valid UTF-8"})),
                        )
                            .into_response();
                }
            },
            Err(_) => {
                return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid_saml_response", "message": "SAMLResponse is not valid base64"})),
                    )
                        .into_response();
            }
        },
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing_saml_response", "message": "SAMLResponse parameter is required"})),
            )
                .into_response();
        }
    };
    let issuer = match extract_saml_response_issuer(&saml_response_xml) {
        Ok(issuer) => issuer,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "saml_response_validation_failed", "message": e.to_string()})),
            )
                .into_response();
        }
    };
    let provider = match providers.iter().find(|p| p.issuer == issuer && p.enabled) {
        Some(p) => p.clone(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "untrusted_saml_provider", "message": format!("No enabled inbound provider matches issuer {issuer}")})),
            )
                .into_response();
        }
    };
    let expected_acs_url = format!(
        "{}/federation/{}/saml/acs",
        state.plan.public_base_url.trim_end_matches('/'),
        realm
    );
    let validated = match validate_saml_acs_response(
        &saml_response_xml,
        &provider,
        &realm_config.issuer,
        &expected_acs_url,
        util::now_seconds(),
        realm_config.protocols.saml.max_clock_skew_seconds,
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "saml_response_validation_failed", "message": e.to_string()})),
            )
                .into_response();
        }
    };
    if let Err(e) = record_saml_acs_replay(
        &state.assertion_replay_cache,
        &realm,
        &provider.id,
        &validated,
        util::now_seconds(),
        realm_config.protocols.saml.max_clock_skew_seconds,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "saml_response_replay_detected", "message": e.to_string()})),
        )
            .into_response();
    }
    let claims = validated.claims;
    let login_plan = match plan_broker_login(
        state.repo.as_ref(),
        &realm,
        &provider.id,
        &providers,
        &HomeRealmDiscoveryRequest {
            login_hint: None,
            domain: None,
            idp_hint: Some(provider.id.clone()),
            social_provider: None,
        },
        &claims,
    )
    .await
    {
        Ok(plan) => plan,
        Err(error) => return broker_login_plan_error_response(error),
    };

    let local_user_id = exec_broker_login_plan(
        state.repo.as_ref(),
        &realm,
        &provider.id,
        &claims,
        &login_plan,
    )
    .await;

    match local_user_id {
        Ok(uid) => Json(serde_json::json!({
            "status": "linked",
            "provider": provider.id,
            "provider_kind": provider.kind.as_str(),
            "local_user_id": uid,
        }))
        .into_response(),
        Err(e) => broker_login_error_response(e, "login_plan_execution_failed"),
    }
}

#[derive(Debug)]
struct ValidatedSamlAcsResponse {
    claims: ExternalIdentityClaims,
    response_id: String,
    assertion_id: String,
    expires_at: u64,
}

/// Replay keys for one ACS presentation: the composite key preserves exact
/// duplicate detection, while the assertion-scoped key closes the relabelling
/// bypass where an assertion-only signature lets a new unsigned Response ID
/// mint a fresh composite key for the same assertion.
fn saml_replay_keys(
    realm: &str,
    provider_id: &str,
    validated: &ValidatedSamlAcsResponse,
) -> [String; 2] {
    [
        format!(
            "saml-acs:{realm}:{provider_id}:{}:{}",
            validated.response_id, validated.assertion_id
        ),
        format!(
            "saml-acs-assertion:{realm}:{provider_id}:{}",
            validated.assertion_id
        ),
    ]
}

/// Replay entries must outlive the whole acceptance window: validation
/// tolerates an expiry up to `skew_seconds` in the past, so the retention
/// deadline extends the nominal expiry by that skew.
fn saml_replay_deadline(validated: &ValidatedSamlAcsResponse, skew_seconds: u64) -> u64 {
    validated.expires_at.saturating_add(skew_seconds)
}

fn record_saml_acs_replay(
    cache: &qid_core::cache::DpopState,
    realm: &str,
    provider_id: &str,
    validated: &ValidatedSamlAcsResponse,
    now: u64,
    skew_seconds: u64,
) -> Result<(), QidError> {
    let deadline = saml_replay_deadline(validated, skew_seconds);
    for key in saml_replay_keys(realm, provider_id, validated) {
        cache.record_replay_key(
            &key,
            deadline,
            now,
            "SAML Response or Assertion ID has already been used (replay detected)",
        )?;
    }
    Ok(())
}

fn extract_saml_response_issuer(xml: &str) -> Result<String, QidError> {
    reject_insecure_saml_response_xml(xml)?;
    let doc = Document::parse(xml).map_err(|e| QidError::BadRequest {
        message: format!("SAMLResponse XML parse failed: {e}"),
    })?;
    let response = response_element(&doc)?;
    direct_child_text(response, SAML_ASSERTION_NS, "Issuer").ok_or_else(|| QidError::BadRequest {
        message: "SAML Response Issuer is required".to_string(),
    })
}

fn validate_saml_acs_response(
    xml: &str,
    provider: &InboundIdentityProvider,
    expected_audience: &str,
    expected_acs_url: &str,
    now: u64,
    clock_skew_seconds: u64,
) -> Result<ValidatedSamlAcsResponse, QidError> {
    reject_insecure_saml_response_xml(xml)?;
    let doc = Document::parse(xml).map_err(|e| QidError::BadRequest {
        message: format!("SAMLResponse XML parse failed: {e}"),
    })?;
    let response = response_element(&doc)?;
    let assertion = single_descendant(response, SAML_ASSERTION_NS, "Assertion")?;
    let verified = validate_saml_signature(xml, response, assertion, provider)?;
    let identity = verified.assertion_claims()?;
    let issuer = if verified.signed_element() == qid_saml::SignedSamlElement::Response {
        direct_child_text(response, SAML_ASSERTION_NS, "Issuer")
            .or_else(|| direct_child_text(assertion, SAML_ASSERTION_NS, "Issuer"))
    } else {
        direct_child_text(assertion, SAML_ASSERTION_NS, "Issuer")
    };
    if response.attribute("ID") != identity.response_id.as_deref()
        || assertion.attribute("ID") != Some(identity.assertion_id.as_str())
        || issuer.as_deref() != Some(identity.issuer.as_str())
        || identity.issuer != provider.issuer
    {
        return Err(QidError::BadRequest {
            message: "SAML verified IDs or issuer do not match protocol tree or inbound provider"
                .to_string(),
        });
    }
    let expires_at = validate_saml_response_protocol(
        response,
        assertion,
        expected_audience,
        expected_acs_url,
        now,
        clock_skew_seconds,
    )?;

    let issuer = identity.issuer;
    let subject = identity.subject;
    let mut claims = [
        ("issuer", &issuer),
        ("external_subject", &subject),
        ("subject", &subject),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), serde_json::json!(value)))
    .collect::<std::collections::BTreeMap<_, _>>();

    for (name, values) in identity.attributes {
        let json_value = if values.len() == 1 {
            serde_json::Value::String(values.into_iter().next().unwrap_or_default())
        } else {
            serde_json::Value::Array(values.into_iter().map(serde_json::Value::String).collect())
        };
        claims.insert(name, json_value);
    }

    Ok(ValidatedSamlAcsResponse {
        claims: ExternalIdentityClaims {
            issuer,
            subject,
            claims,
        },
        response_id: identity.response_id.ok_or_else(|| QidError::BadRequest {
            message: "SAML Response ID is required".to_string(),
        })?,
        assertion_id: identity.assertion_id,
        expires_at,
    })
}

fn validate_saml_signature<'a>(
    xml: &'a str,
    response: Node<'_, '_>,
    assertion: Node<'_, '_>,
    provider: &InboundIdentityProvider,
) -> Result<qid_saml::VerifiedSamlDocument<'a>, QidError> {
    if provider.saml_signing_certificates.is_empty() {
        return Err(QidError::Unauthorized {
            message: "inbound SAML provider has no signing certificates".to_string(),
        });
    }
    let signatures = response
        .descendants()
        .filter(|node| is_element(*node, XMLDSIG_NS, "Signature"))
        .collect::<Vec<_>>();
    if signatures.len() != 1 {
        return Err(QidError::BadRequest {
            message: "SAML Response must contain exactly one XML signature".to_string(),
        });
    }
    let signature = signatures[0];
    let reference_uri = signature
        .descendants()
        .find(|node| is_element(*node, XMLDSIG_NS, "Reference"))
        .and_then(|node| node.attribute("URI"))
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Signature Reference URI is required".to_string(),
        })?;
    let response_id = response
        .attribute("ID")
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Response ID is required".to_string(),
        })?;
    let assertion_id = assertion
        .attribute("ID")
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Assertion ID is required".to_string(),
        })?;
    let expected = if reference_uri == format!("#{response_id}") {
        qid_saml::SignedSamlElement::Response
    } else if reference_uri == format!("#{assertion_id}") {
        qid_saml::SignedSamlElement::Assertion
    } else {
        return Err(QidError::BadRequest {
            message: "SAML Signature Reference URI must target the Response or Assertion ID"
                .to_string(),
        });
    };
    let signature_method = signature
        .descendants()
        .find(|node| is_element(*node, XMLDSIG_NS, "SignatureMethod"))
        .and_then(|node| node.attribute("Algorithm"))
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML SignatureMethod Algorithm is required".to_string(),
        })?;
    let algorithm =
        qid_saml::SamlXmlSignatureAlgorithm::from_uri(signature_method).ok_or_else(|| {
            QidError::BadRequest {
                message: "SAML SignatureMethod Algorithm is not supported".to_string(),
            }
        })?;

    let mut last_error = None;
    for certificate in &provider.saml_signing_certificates {
        let public_key_pem = match qid_saml::cert_pem_to_public_key_pem_from_pem(certificate) {
            Ok(public_key_pem) => public_key_pem,
            Err(err) => {
                last_error = Some(err);
                continue;
            }
        };
        match qid_saml::verify_saml_xml_signature_for(
            qid_saml::SamlSignatureInputs {
                document: xml,
                public_key_pem: public_key_pem.as_bytes(),
                profile: algorithm,
            },
            expected,
        ) {
            Ok(verified) => return Ok(verified),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| QidError::Unauthorized {
        message: "SAML XML signature verification failed".to_string(),
    }))
}

fn validate_saml_response_protocol(
    response: Node<'_, '_>,
    assertion: Node<'_, '_>,
    expected_audience: &str,
    expected_acs_url: &str,
    now: u64,
    clock_skew_seconds: u64,
) -> Result<u64, QidError> {
    saml_response_status(response, expected_acs_url)?;
    let conditions = saml_assertion_conditions(assertion, expected_audience)?;
    let expires_at =
        saml_subject_confirmation(assertion, expected_acs_url, now, clock_skew_seconds)?;
    if let Some(not_before) = conditions.attribute("NotBefore") {
        validate_not_before(not_before, now, clock_skew_seconds, "SAML Conditions")?;
    }
    if let Some(not_on_or_after) = conditions.attribute("NotOnOrAfter") {
        validate_not_on_or_after(not_on_or_after, now, clock_skew_seconds, "SAML Conditions")?;
    }
    Ok(expires_at)
}
fn saml_response_status(response: Node<'_, '_>, expected_acs_url: &str) -> Result<(), QidError> {
    let status_code = response
        .descendants()
        .find(|node| is_element(*node, SAML_PROTOCOL_NS, "StatusCode"))
        .and_then(|node| node.attribute("Value"))
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Response StatusCode is required".to_string(),
        })?;
    if status_code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
        return Err(QidError::BadRequest {
            message: "SAML Response status is not Success".to_string(),
        });
    }
    if response.attribute("Destination") != Some(expected_acs_url) {
        return Err(QidError::BadRequest {
            message: "SAML Response Destination does not match ACS URL".to_string(),
        });
    }
    if response.attribute("InResponseTo").is_some() {
        return Err(QidError::BadRequest {
            message:
                "SAML Response InResponseTo cannot be validated without an outstanding request"
                    .to_string(),
        });
    }
    Ok(())
}

fn saml_assertion_conditions<'a, 'b>(
    assertion: Node<'a, 'b>,
    expected_audience: &str,
) -> Result<Node<'a, 'b>, QidError> {
    let mut conditions = assertion
        .children()
        .filter(|node| is_element(*node, SAML_ASSERTION_NS, "Conditions"));
    let conditions = match (conditions.next(), conditions.next()) {
        (Some(conditions), None) => conditions,
        _ => {
            return Err(QidError::BadRequest {
                message: "SAML Assertion must contain exactly one direct Conditions element"
                    .to_string(),
            });
        }
    };
    // SAML AudienceRestriction groups combine with AND semantics: the realm
    // issuer must appear in every group. Only direct Audience children of a
    // direct AudienceRestriction group under Conditions count; stray Audience
    // elements elsewhere never satisfy the check.
    let mut restriction_count = 0;
    let mut one_time_use_seen = false;
    for condition in conditions.children().filter(|node| node.is_element()) {
        if is_element(condition, SAML_ASSERTION_NS, "AudienceRestriction") {
            restriction_count += 1;
            if condition
                .children()
                .filter(|node| node.is_element())
                .any(|node| !is_element(node, SAML_ASSERTION_NS, "Audience"))
            {
                return Err(QidError::BadRequest {
                    message: "SAML AudienceRestriction contains an unsupported element child"
                        .to_string(),
                });
            }
            let group = condition
                .children()
                .filter(|node| is_element(*node, SAML_ASSERTION_NS, "Audience"))
                .filter_map(|node| node.text())
                .map(str::trim)
                .collect::<Vec<_>>();
            if !group.contains(&expected_audience) {
                return Err(QidError::BadRequest {
                    message: "SAML Assertion Audience does not match realm issuer".to_string(),
                });
            }
        } else if is_element(condition, SAML_ASSERTION_NS, "OneTimeUse") {
            if one_time_use_seen
                || condition.attributes().len() != 0
                || condition.children().any(|node| {
                    node.is_element()
                        || (node.is_text() && !node.text().unwrap_or_default().trim().is_empty())
                })
            {
                return Err(QidError::BadRequest {
                    message: "SAML Conditions allows at most one empty OneTimeUse element"
                        .to_string(),
                });
            }
            // Every assertion is recorded for replay before any broker effects,
            // so OneTimeUse needs no additional consumption mechanism.
            one_time_use_seen = true;
        } else {
            return Err(QidError::BadRequest {
                message: format!(
                    "SAML Conditions contains an unsupported condition element: {}",
                    condition.tag_name().name()
                ),
            });
        }
    }
    if restriction_count == 0 {
        return Err(QidError::BadRequest {
            message: "SAML Assertion Audience does not match realm issuer".to_string(),
        });
    }
    Ok(conditions)
}

fn saml_subject_confirmation(
    assertion: Node<'_, '_>,
    expected_acs_url: &str,
    now: u64,
    clock_skew_seconds: u64,
) -> Result<u64, QidError> {
    let confirmation = assertion
        .descendants()
        .find(|node| is_element(*node, SAML_ASSERTION_NS, "SubjectConfirmation"))
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Assertion SubjectConfirmation is required".to_string(),
        })?;
    if confirmation.attribute("Method") != Some("urn:oasis:names:tc:SAML:2.0:cm:bearer") {
        return Err(QidError::BadRequest {
            message: "SAML Assertion SubjectConfirmation Method must be bearer".to_string(),
        });
    }
    let confirmation_data = confirmation
        .descendants()
        .find(|node| is_element(*node, SAML_ASSERTION_NS, "SubjectConfirmationData"))
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML Assertion SubjectConfirmationData is required".to_string(),
        })?;
    if confirmation_data.attribute("NotBefore").is_some() {
        return Err(QidError::BadRequest {
            message:
                "SAML SubjectConfirmationData NotBefore is unsupported for bearer confirmation"
                    .to_string(),
        });
    }
    if confirmation_data.attribute("Recipient") != Some(expected_acs_url) {
        return Err(QidError::BadRequest {
            message: "SAML Assertion Recipient does not match ACS URL".to_string(),
        });
    }
    if confirmation_data.attribute("InResponseTo").is_some() {
        return Err(QidError::BadRequest {
            message:
                "SAML Assertion InResponseTo cannot be validated without an outstanding request"
                    .to_string(),
        });
    }
    let subject_confirmation_expires_at =
        confirmation_data
            .attribute("NotOnOrAfter")
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML SubjectConfirmationData NotOnOrAfter is required".to_string(),
            })?;
    let expires_at = validate_not_on_or_after(
        subject_confirmation_expires_at,
        now,
        clock_skew_seconds,
        "SAML SubjectConfirmationData",
    )?;
    Ok(expires_at)
}

fn reject_insecure_saml_response_xml(xml: &str) -> Result<(), QidError> {
    let lowered = xml.to_ascii_lowercase();
    if lowered.contains("<!doctype") || lowered.contains("<!entity") {
        return Err(QidError::BadRequest {
            message: "SAMLResponse XML must not contain DTD or entity declarations".to_string(),
        });
    }
    Ok(())
}

fn response_element<'a>(doc: &'a Document<'a>) -> Result<Node<'a, 'a>, QidError> {
    let response = doc.root_element();
    if !is_element(response, SAML_PROTOCOL_NS, "Response") {
        return Err(QidError::BadRequest {
            message: "SAMLResponse root element must be Response".to_string(),
        });
    }
    Ok(response)
}

fn single_descendant<'a>(
    root: Node<'a, 'a>,
    namespace: &str,
    name: &str,
) -> Result<Node<'a, 'a>, QidError> {
    let mut matches = root
        .descendants()
        .filter(|node| is_element(*node, namespace, name))
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(QidError::BadRequest {
            message: format!("SAML Response must contain exactly one {name} element"),
        });
    }
    Ok(matches.remove(0))
}

fn direct_child_text(node: Node<'_, '_>, namespace: &str, name: &str) -> Option<String> {
    node.children()
        .find(|child| is_element(*child, namespace, name))
        .and_then(|child| child.text())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn is_element(node: Node<'_, '_>, namespace: &str, name: &str) -> bool {
    node.has_tag_name((namespace, name))
}

fn validate_not_before(value: &str, now: u64, skew: u64, context: &str) -> Result<(), QidError> {
    let timestamp = parse_saml_timestamp(value)?;
    if timestamp > now.saturating_add(skew) {
        return Err(QidError::BadRequest {
            message: format!("{context} is not yet valid"),
        });
    }
    Ok(())
}

fn validate_not_on_or_after(
    value: &str,
    now: u64,
    skew: u64,
    context: &str,
) -> Result<u64, QidError> {
    let timestamp = parse_saml_timestamp(value)?;
    if timestamp <= now.saturating_sub(skew) {
        return Err(QidError::BadRequest {
            message: format!("{context} has expired"),
        });
    }
    Ok(timestamp)
}

fn parse_saml_timestamp(value: &str) -> Result<u64, QidError> {
    // Retain unsigned Unix epoch seconds as a separate accepted representation.
    if let Ok(epoch) = value.parse::<u64>() {
        return Ok(epoch);
    }
    parse_rfc3339_utc(value).ok_or_else(|| QidError::BadRequest {
        message: format!("SAML timestamp is invalid: {value}"),
    })
}

fn parse_rfc3339_utc(value: &str) -> Option<u64> {
    // SAML timestamps here are UTC-only; require the existing `Z` form.
    if !value.ends_with('Z') {
        return None;
    }
    // Unix-second conversion cannot preserve leap-second instants, so reject
    // second 60 before the RFC3339 parser can normalize it.
    let seconds = value.as_bytes().get(17..19)?;
    if !seconds.iter().all(u8::is_ascii_digit) || seconds[0] > b'5' {
        return None;
    }
    let timestamp =
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()?;
    u64::try_from(timestamp.unix_timestamp()).ok()
}

#[cfg(test)]
#[path = "saml/tests/mod.rs"]
mod tests;
