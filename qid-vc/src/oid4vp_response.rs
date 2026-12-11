//! Opt-in OID4VP verifier `direct_post` response consumption.
//!
//! The wallet `POST`s an `application/x-www-form-urlencoded` body with
//! `state` and `vp_token` to `/vc/v1/verifier/response`. This profile's
//! DCQL query asks for one `dc+sd-jwt` credential, so the final-profile
//! shape is `vp_token={"qid_identity": ["<presentation>"]}`. Unrecognized
//! response parameters are ignored as required by OID4VP; wallet error
//! responses and extra query-result entries are outside this subset and fail
//! closed. There is no
//! redirect: success returns `200` with the verified claims, failures keep
//! their OAuth error code and status.
//!
//! The handler atomically consumes the session keyed by `state` with
//! [`take_oid4vp_session`](crate::oid4vp_session::take_oid4vp_session),
//! so the first response wins and any replay reads as missing or already
//! used. Consumed sessions stay consumed even when the response itself is
//! rejected. After the take the stored session is re-checked against the
//! verifier realm config, the trusted issuer realm key and the persistent
//! status record are resolved, and the presentation is verified with the
//! shared [`verify_dc_sd_jwt_oid4vp_presentation`] using the session's
//! client audience and nonce plus the configured freshness policy. The
//! largest configured verifier limit bounds streaming body collection; the
//! selected realm's `max_presentation_bytes` bounds the complete form body
//! before session consumption and the presentation inside the verifier.
//!
//! The result carries only the requested verified claims. Error messages
//! never echo the state, the presentation, disclosures, salts, digests or
//! claim values, and the raw presentation is held in memory only: it is
//! never logged or persisted.

use axum::{
    Json,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::oid4vp::OID4VP_DCQL_CREDENTIAL_ID;
use crate::oid4vp_session::{peek_oid4vp_session, take_oid4vp_session};
use crate::oid4vp_verifier::{DcSdJwtOid4VpPolicy, verify_dc_sd_jwt_oid4vp_presentation};
use crate::{bad_request, decode_base64url_json, error_response};

/// Sanitized `direct_post` result: exactly the requested verified claims.
///
/// No presentation bytes, disclosures, salts, digests, status subject or
/// unrequested claim ever appears here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4VpDirectPostResult {
    pub verified_claims: BTreeMap<String, Value>,
}

fn missing_or_used() -> QidError {
    QidError::BadRequest {
        message: "OID4VP session is missing, expired, or already used".to_string(),
    }
}

/// Unauthenticated `direct_post` response consumption for one verifier
/// realm session. See the module documentation for the accepted shape.
pub(crate) async fn direct_post_response_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let response = match require_form_content_type(&headers) {
        Err(error) => error_response(error),
        Ok(()) => match configured_direct_post_body_limit(&state) {
            Err(error) => error_response(error),
            Ok(limit) => match to_bytes(body, limit).await {
                Err(_) => error_response(bad_request("OID4VP direct_post body is malformed")),
                Ok(body) => match accept_direct_post(&state, &body).await {
                    Ok(result) => (StatusCode::OK, Json(result)).into_response(),
                    Err(error) => error_response(error),
                },
            },
        },
    };
    no_store(response)
}

/// Bound streaming body collection using the largest caller-configured
/// verifier limit. The selected session's (possibly smaller) limit is
/// checked again before consumption. With no enabled verifier there is no
/// response body to accept.
fn configured_direct_post_body_limit<R: Repository>(state: &SharedState<R>) -> QidResult<usize> {
    state
        .config
        .realms
        .iter()
        .filter(|realm| realm.protocols.vc.verifier.enabled)
        .filter_map(|realm| realm.protocols.vc.verifier.max_presentation_bytes)
        .max()
        .ok_or_else(|| bad_request("OID4VP verifier is not configured"))
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

async fn accept_direct_post<R: Repository>(
    state: &Arc<SharedState<R>>,
    body: &[u8],
) -> QidResult<Oid4VpDirectPostResult> {
    // The direct_post protocol requires UTF-8 form data. The body is first
    // collected with the configured global verifier cap; strict decoding
    // below rejects invalid percent escapes and non-UTF-8 values.
    let fields = form_fields(body)?;
    let state_value = single_field(&fields, "state")?;
    // Use a non-consuming lookup only to select the per-realm size policy.
    // A body over that limit is rejected without burning the session.
    let preview = peek_oid4vp_session(state.shared_cache.as_ref(), state_value)
        .map_err(|_| missing_or_used())?;
    let preview_realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == preview.realm_id)
        .ok_or_else(missing_or_used)?;
    let preview_verifier = &preview_realm.protocols.vc.verifier;
    let Some(max_presentation_bytes) = preview_verifier
        .enabled
        .then_some(preview_verifier.max_presentation_bytes)
        .flatten()
    else {
        return Err(missing_or_used());
    };
    if body.len() > max_presentation_bytes {
        return Err(bad_request("OID4VP direct_post body is malformed"));
    }
    // Envelope shape is checked before the atomic take so malformed bodies
    // never burn a session the wallet could still complete. Once taken, all
    // proof/status failures remain consumed and replay is impossible.
    let presentation = single_presentation(&fields)?;
    let session = take_oid4vp_session(state.shared_cache.as_ref(), state_value)?;
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == session.realm_id)
        .ok_or_else(missing_or_used)?;
    let verifier = &realm_config.protocols.vc.verifier;
    if !verifier.enabled {
        return Err(missing_or_used());
    }
    let issuer_realm_id = verifier.issuer_realm_id.clone().unwrap_or_default();
    let trusted_issuer = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == issuer_realm_id)
        .map(|realm| realm.issuer.clone())
        .ok_or_else(missing_or_used)?;
    let matches_config = session.issuer == trusted_issuer
        && Some(session.vct.as_str()) == verifier.vct.as_deref()
        && Some(session.client_id.as_str()) == verifier.client_id.as_deref()
        && session.requested_claims == verifier.requested_claims;
    if !matches_config || session.request_object.is_empty() {
        return Err(missing_or_used());
    }
    let (Some(max_presentation_bytes), Some(key_binding_max_age_seconds), Some(clock_skew_seconds)) = (
        verifier.max_presentation_bytes,
        verifier.key_binding_max_age_seconds,
        verifier.clock_skew_seconds,
    ) else {
        return Err(missing_or_used());
    };
    let credential_id = unverified_status_id(&presentation)?;
    let status = state
        .repo
        .get_vc_credential_status(&credential_id)
        .await?
        .ok_or_else(|| bad_request("credential status is not known to this issuer"))?;
    if status.realm_id != issuer_realm_id {
        return Err(bad_request("credential status belongs to another realm"));
    }
    let signer = state
        .vc_issuer_signers
        .get(&issuer_realm_id)
        .ok_or_else(|| bad_request("VC issuer key is not configured for this realm"))?;
    let policy = DcSdJwtOid4VpPolicy {
        max_presentation_bytes,
        key_binding_max_age_seconds,
        clock_skew_seconds,
    };
    let verification = verify_dc_sd_jwt_oid4vp_presentation(
        signer.as_ref(),
        trusted_issuer.as_str(),
        verifier.vct.as_deref().unwrap_or_default(),
        &status,
        &presentation,
        session.client_id.as_str(),
        session.nonce.as_str(),
        session.requested_claims.as_slice(),
        &policy,
        qid_core::util::now_seconds(),
    )?;
    Ok(Oid4VpDirectPostResult {
        verified_claims: verification.verified_claims,
    })
}

fn require_form_content_type(headers: &HeaderMap) -> QidResult<()> {
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(content_type) = content_types.next() else {
        return Err(bad_request("OID4VP direct_post body is malformed"));
    };
    if content_types.next().is_some() {
        return Err(bad_request("OID4VP direct_post body is malformed"));
    }
    let content_type = content_type.to_str().unwrap_or_default();
    let mut parts = content_type.split(';');
    let media_type = parts.next().unwrap_or_default().trim();
    if !media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return Err(bad_request("OID4VP direct_post body is malformed"));
    }
    for parameter in parts {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("charset")
            && !value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        {
            return Err(bad_request("OID4VP direct_post body is malformed"));
        }
    }
    Ok(())
}

fn form_fields(body: &[u8]) -> QidResult<Vec<(String, String)>> {
    if body.is_empty() || std::str::from_utf8(body).is_err() {
        return Err(bad_request("OID4VP direct_post body is malformed"));
    }
    body.split(|byte| *byte == b'&')
        .map(|field| {
            if field.is_empty() {
                return Err(bad_request("OID4VP direct_post body is malformed"));
            }
            let separator = field.iter().position(|byte| *byte == b'=');
            let (name, value) = separator.map_or((field, &[][..]), |index| {
                (&field[..index], &field[index + 1..])
            });
            let name = decode_form_component(name)?;
            let value = decode_form_component(value)?;
            if name.is_empty() {
                return Err(bad_request("OID4VP direct_post body is malformed"));
            }
            Ok((name, value))
        })
        .collect()
}

fn decode_form_component(value: &[u8]) -> QidResult<String> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let Some(hex) = value.get(index + 1..index + 3) else {
                    return Err(bad_request("OID4VP direct_post body is malformed"));
                };
                let (Some(high), Some(low)) = (hex_digit(hex[0]), hex_digit(hex[1])) else {
                    return Err(bad_request("OID4VP direct_post body is malformed"));
                };
                decoded.push((high << 4) | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| bad_request("OID4VP direct_post body is malformed"))
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Exactly one non-empty occurrence of a required response parameter.
/// Unrecognized response parameters are ignored per OID4VP 1.0.
fn single_field<'a>(fields: &'a [(String, String)], name: &str) -> QidResult<&'a str> {
    let mut values = fields
        .iter()
        .filter(|(field, _)| field == name)
        .map(|(_, value)| value.as_str());
    match (values.next(), values.next()) {
        (Some(value), None) if !value.is_empty() => Ok(value),
        _ => Err(bad_request("OID4VP direct_post body is malformed")),
    }
}

/// The final-profile `vp_token` for this single-credential DCQL query: a
/// JSON object with exactly the configured query id mapping to an array
/// containing one non-empty presentation string. Bare strings, zero or
/// multiple presentations, missing, wrong or extra entries fail closed.
fn single_presentation(fields: &[(String, String)]) -> QidResult<String> {
    if fields.iter().any(|(field, _)| field == "error") {
        return Err(bad_request("OID4VP response result is malformed"));
    }
    let vp_token = single_field(fields, "vp_token")?;
    let value = qid_core::web::parse_strict_json_value(vp_token.as_bytes())
        .map_err(|_| bad_request("OID4VP response result is malformed"))?;
    let object = value
        .as_object()
        .ok_or_else(|| bad_request("OID4VP response result is malformed"))?;
    if object.len() != 1 {
        return Err(bad_request("OID4VP response result is malformed"));
    }
    let presentations = object
        .get(OID4VP_DCQL_CREDENTIAL_ID)
        .and_then(Value::as_array)
        .ok_or_else(|| bad_request("OID4VP response result is malformed"))?;
    if presentations.len() != 1 {
        return Err(bad_request("OID4VP response result is malformed"));
    }
    let presentation = presentations[0]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| bad_request("OID4VP response result is malformed"))?;
    Ok(presentation.to_string())
}

/// Unverified status pointer used only as an index into the configured
/// trust set. The full verifier below re-checks the signature, the status
/// binding and every claim before trusting anything from this payload.
fn unverified_status_id(presentation: &str) -> QidResult<String> {
    let (sd_prefix, _) = presentation
        .rsplit_once('~')
        .ok_or_else(|| bad_request("OID4VP presentation is malformed"))?;
    let issuer_jwt = sd_prefix
        .split('~')
        .next()
        .filter(|segment| !segment.is_empty())
        .ok_or_else(|| bad_request("OID4VP presentation is malformed"))?;
    let payload_part = issuer_jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| bad_request("OID4VP presentation is malformed"))?;
    let payload: Value = decode_base64url_json(payload_part, "issuer JWT payload")?;
    let credential_id = payload
        .get("qid_status")
        .and_then(|status| status.get("credential_id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if credential_id.is_empty() {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    Ok(credential_id.to_string())
}

#[cfg(test)]
mod direct_post_shape_tests {
    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    fn presentation_object(entries: &[(&str, &str)]) -> String {
        let mut object = serde_json::Map::new();
        for (id, presentation) in entries {
            object.insert(
                (*id).to_string(),
                Value::Array(vec![Value::String((*presentation).to_string())]),
            );
        }
        serde_json::Value::Object(object).to_string()
    }

    #[test]
    fn accepts_single_expected_result() {
        let vp_token = presentation_object(&[(OID4VP_DCQL_CREDENTIAL_ID, "presentation")]);
        let parsed = single_presentation(&fields(&[("state", "s"), ("vp_token", &vp_token)]));
        assert_eq!(parsed.unwrap(), "presentation");
    }

    #[test]
    fn rejects_malformed_and_extra_results() {
        let valid = presentation_object(&[(OID4VP_DCQL_CREDENTIAL_ID, "presentation")]);
        let cases: Vec<Vec<(String, String)>> = vec![
            fields(&[]),
            fields(&[("state", "s")]),
            fields(&[(OID4VP_DCQL_CREDENTIAL_ID, "presentation")]),
            fields(&[("state", "s"), ("vp_token", "")]),
            fields(&[("state", ""), ("vp_token", &valid)]),
            fields(&[("state", "s"), ("state", "s"), ("vp_token", &valid)]),
            fields(&[("state", "s"), ("vp_token", &valid), ("vp_token", &valid)]),
            fields(&[("state", "s"), ("vp_token", "presentation")]),
            fields(&[("state", "s"), ("vp_token", "[\"presentation\"]")]),
            fields(&[("state", "s"), ("vp_token", "{}")]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &serde_json::json!({ OID4VP_DCQL_CREDENTIAL_ID: [] }).to_string(),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &serde_json::json!({
                        OID4VP_DCQL_CREDENTIAL_ID: ["one", "two"]
                    })
                    .to_string(),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &format!(
                        r#"{{"{}": ["one"], "{}": ["two"]}}"#,
                        OID4VP_DCQL_CREDENTIAL_ID, OID4VP_DCQL_CREDENTIAL_ID
                    ),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &presentation_object(&[(OID4VP_DCQL_CREDENTIAL_ID, "")]),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &presentation_object(&[("other_result", "presentation")]),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &presentation_object(&[
                        (OID4VP_DCQL_CREDENTIAL_ID, "presentation"),
                        ("other_result", "presentation"),
                    ]),
                ),
            ]),
            fields(&[
                ("state", "s"),
                (
                    "vp_token",
                    &presentation_object(&[(OID4VP_DCQL_CREDENTIAL_ID, "1")]).replace("\"1\"", "1"),
                ),
            ]),
            fields(&[
                ("state", "s"),
                ("vp_token", &valid),
                ("error", "access_denied"),
            ]),
        ];
        for (index, case) in cases.iter().enumerate() {
            let accepted = single_field(case, "state")
                .and_then(|_| single_presentation(case))
                .is_ok();
            assert!(!accepted, "case {index} must fail closed");
        }
    }

    #[test]
    fn rejects_non_form_content_type() {
        for content_type in [
            "application/json",
            "text/plain",
            "multipart/form-data; boundary=boundary",
            "",
        ] {
            let mut headers = HeaderMap::new();
            if !content_type.is_empty() {
                headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            }
            assert!(
                require_form_content_type(&headers).is_err(),
                "must reject {content_type:?}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=UTF-8"
                .parse()
                .unwrap(),
        );
        assert!(require_form_content_type(&headers).is_ok());
        headers.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=ISO-8859-1"
                .parse()
                .unwrap(),
        );
        assert!(require_form_content_type(&headers).is_err());
        headers.remove(header::CONTENT_TYPE);
        headers.append(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        headers.append(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert!(require_form_content_type(&headers).is_err());
        assert!(form_fields(b"").is_err());
        assert!(form_fields(b"state=%FF").is_err());
        assert!(form_fields(b"state=%XZ").is_err());
        assert!(form_fields(b"state=ok&&vp_token=value").is_err());
    }
}
