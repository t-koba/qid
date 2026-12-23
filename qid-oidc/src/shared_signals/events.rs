use super::*;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SecurityEventToken {
    pub iss: String,
    pub jti: String,
    pub iat: u64,
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub stream_id: Option<String>,
    pub events: BTreeMap<String, serde_json::Value>,
}

/// Receive a single Security Event Token (SET) per RFC 8417. The SET may
/// carry one or more CAEP/RISC event payloads, addressed by URI.
pub(super) async fn receive_event<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    receive_event_response(&state, None, &headers, &body).await
}

pub(super) async fn receive_event_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    receive_event_response(&state, Some(&realm), &headers, &body).await
}

pub(super) async fn receive_event_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
    headers: &HeaderMap,
    body: &str,
) -> axum::response::Response {
    let realm = match ssf_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let reject = || {
        qid_http::error_response(bad_request(
            "SSF events require Content-Type application/secevent+jwt",
        ))
    };
    let content_type = match qid_http::sole_header_value(headers, &header::CONTENT_TYPE) {
        Ok(Some(value)) => value,
        _ => return reject(),
    };
    if !content_type.split(';').next().is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/secevent+jwt")
    }) {
        return reject();
    }
    let token = body.trim();
    if let Err(error) = qid_core::jwt::check_jwt_header(token) {
        return qid_http::error_response(unauthorized(format!("invalid SET header: {error}")));
    }
    let header = match jsonwebtoken::decode_header(token) {
        Ok(header) => header,
        Err(error) => {
            return qid_http::error_response(unauthorized(format!("invalid SET header: {error}")));
        }
    };
    if header.typ.as_deref() != Some("secevent+jwt") {
        return qid_http::error_response(unauthorized("SSF events require typ=secevent+jwt"));
    }
    let Some(stream_id) = unverified_set_stream_id(token) else {
        return qid_http::error_response(unauthorized("SET stream_id is required"));
    };
    let stream = match state.repo.get_ssf_stream(&realm.id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) if stream.status == "active" => stream,
            Some(_) => {
                return qid_http::error_response(unauthorized("SET stream is not active"));
            }
            None => {
                return qid_http::error_response(internal_error("stored SSF stream is malformed"));
            }
        },
        Ok(None) => {
            return qid_http::error_response(unauthorized(
                "SET stream is not registered for realm",
            ));
        }
        Err(error) => return qid_http::error_response(error),
    };
    let set = match verify_security_event_token_for_stream(token, &stream) {
        Ok(set) => set,
        Err(error) => return qid_http::error_response(error),
    };
    let Some(exp) = set.exp else {
        return qid_http::error_response(unauthorized("SET exp is required"));
    };
    let now = util::now_seconds();
    if exp <= now {
        return qid_http::error_response(unauthorized("SET has expired"));
    }
    match state
        .repo
        .record_ssf_set_jti(
            &stream.realm_id,
            &set.iss,
            &stream.stream_id,
            &set.jti,
            exp,
            now,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return qid_http::error_response(unauthorized(
                "SET jti has already been received for this issuer and stream",
            ));
        }
        Err(error) => return qid_http::error_response(error),
    }
    if set.events.is_empty() {
        return qid_http::error_response(bad_request("SET must contain at least one event"));
    }
    for (event_type, payload) in &set.events {
        if !is_known_event_type(event_type) {
            return qid_http::error_response(bad_request(format!(
                "unknown SET event type: {event_type}"
            )));
        }
        if !stream
            .events_requested
            .iter()
            .any(|allowed| allowed == event_type)
        {
            return qid_http::error_response(unauthorized(format!(
                "SET event type is not enabled for stream: {event_type}"
            )));
        }
        tracing::info!(
            iss = %set.iss,
            jti = %set.jti,
            event_type = %event_type,
            "received shared signal"
        );
        // The payload is opaque to the receiver beyond the event type; we
        // expose it for audit/metrics pipelines through the tracing
        // subscriber so downstream consumers can hook in.
        let _ = payload;
    }
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "jti": set.jti })),
    )
        .into_response()
}

pub(super) fn verify_security_event_token_for_stream(
    token: &str,
    stream: &SsfStream,
) -> QidResult<SecurityEventToken> {
    qid_core::jwt::check_jwt_header(token)
        .map_err(|error| unauthorized(format!("invalid SET header: {error}")))?;
    let header = jsonwebtoken::decode_header(token)
        .map_err(|error| unauthorized(format!("invalid SET header: {error}")))?;
    let jwk = set_verification_jwk(&stream.transmitter_jwks, header.kid.as_deref())?;
    let data = verify_jwt_signature_with_claims(
        token,
        jwk,
        &stream.transmitter_alg,
        &stream.audience,
        &stream.transmitter_issuer,
    )
    .map_err(|error| unauthorized(format!("invalid SET: {}", error.message())))?;
    let claims = data.claims;
    let Some(jti) = claims.jti.filter(|value| !value.trim().is_empty()) else {
        return Err(unauthorized("SET jti is required"));
    };
    let Some(iat) = claims.iat else {
        return Err(unauthorized("SET iat is required"));
    };
    if claims.exp.is_none() {
        return Err(unauthorized("SET exp is required"));
    }
    let stream_id = claims
        .extra
        .get("stream_id")
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned);
    if stream_id.as_deref() != Some(stream.stream_id.as_str()) {
        return Err(unauthorized(
            "SET stream_id does not match registered stream",
        ));
    }
    let events = claims
        .extra
        .get("events")
        .and_then(|value| value.as_object())
        .map(|obj| {
            obj.iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    Ok(SecurityEventToken {
        iss: claims.iss.unwrap_or_default(),
        jti,
        iat: iat as u64,
        aud: Audience::primary_string(claims.aud),
        exp: claims.exp.map(|value| value as u64),
        stream_id,
        events,
    })
}

pub(super) fn set_verification_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> QidResult<&'a Jwk> {
    if let Some(kid) = kid {
        return jwks
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or_else(|| unauthorized("SET kid is not registered for stream"));
    }
    if jwks.keys.len() == 1 {
        return Ok(&jwks.keys[0]);
    }
    Err(unauthorized(
        "SET kid is required when stream has multiple keys",
    ))
}

pub(super) fn unverified_set_stream_id(token: &str) -> Option<String> {
    let [_, payload, _] = qid_core::jwt::split_compact_jwt(token).ok()?;
    let value = qid_core::jwt::decode_jwt_json_part(payload).ok()?;
    value
        .get("stream_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}

pub(super) fn is_known_event_type(event_type: &str) -> bool {
    CAEP_EVENT_TYPES.contains(&event_type)
        || RISC_EVENT_TYPES.contains(&event_type)
        || SCIM_EVENT_TYPES.contains(&event_type)
}

/// Encode a Security Event Token (SET) for delivery to a configured
/// stream. Useful in tests and in the integration test for out-of-band
/// delivery.
pub fn encode_security_event_token(
    private_pem: &[u8],
    public_jwk: &qid_crypto::Jwk,
    set: &SecurityEventToken,
) -> QidResult<String> {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "iss".to_string(),
        serde_json::Value::String(set.iss.clone()),
    );
    payload.insert(
        "jti".to_string(),
        serde_json::Value::String(set.jti.clone()),
    );
    payload.insert("iat".to_string(), serde_json::Value::Number(set.iat.into()));
    if let Some(aud) = &set.aud {
        payload.insert("aud".to_string(), serde_json::Value::String(aud.clone()));
    }
    if let Some(exp) = set.exp {
        payload.insert("exp".to_string(), serde_json::Value::Number(exp.into()));
    }
    if let Some(stream_id) = &set.stream_id {
        payload.insert(
            "stream_id".to_string(),
            serde_json::Value::String(stream_id.clone()),
        );
    }
    let events_value = serde_json::to_value(&set.events)
        .map_err(|e| internal_error(format!("failed to serialize SET events: {e}")))?;
    payload.insert("events".to_string(), events_value);
    let payload_value = serde_json::Value::Object(payload);
    sign_es256_jwt_with_jwk_header(private_pem, public_jwk, "secevent+jwt", &payload_value)
        .map_err(|e| internal_error(format!("failed to sign SET: {e}")))
}
