use super::*;

pub(super) async fn list_streams(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::GET, "/ssf/stream").await
    {
        return qid_http::error_response(error);
    }
    let streams = match state.repo.list_ssf_streams(&realm.id).await {
        Ok(streams) => streams
            .into_iter()
            .filter_map(record_to_stream)
            .collect::<Vec<_>>(),
        Err(error) => return qid_http::error_response(error),
    };
    Json(serde_json::json!({
        "streams": streams,
    }))
    .into_response()
}

pub(super) async fn list_streams_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let realm_config = match ssf_realm(&state, Some(&realm)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm}/ssf/stream");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm_config, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    let streams = match state.repo.list_ssf_streams(&realm).await {
        Ok(streams) => streams
            .into_iter()
            .filter_map(record_to_stream)
            .collect::<Vec<_>>(),
        Err(error) => return qid_http::error_response(error),
    };
    Json(serde_json::json!({
        "streams": streams,
    }))
    .into_response()
}

pub(super) async fn create_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    JsonObject(payload): JsonObject<SsfCreateStreamRequest>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::POST, "/ssf/stream").await
    {
        return qid_http::error_response(error);
    }
    create_stream_response(&state, realm.id.clone(), payload).await
}

pub(super) async fn create_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    JsonObject(payload): JsonObject<SsfCreateStreamRequest>,
) -> impl IntoResponse {
    let realm_config = match ssf_realm(&state, Some(&realm)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm}/ssf/stream");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm_config, &headers, &Method::POST, &path).await
    {
        return qid_http::error_response(error);
    }
    create_stream_response(&state, realm, payload).await
}

pub(super) async fn create_stream_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: String,
    payload: SsfCreateStreamRequest,
) -> axum::response::Response {
    if payload.events_requested.is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream events_requested must not be empty",
        ));
    }
    for event_type in &payload.events_requested {
        if !is_known_event_type(event_type) {
            return qid_http::error_response(bad_request(format!(
                "unknown SSF event type requested: {event_type}"
            )));
        }
    }
    let DeliveryMethod::HttpPost { url, .. } = &payload.delivery;
    if payload.outbound_transmission
        && payload
            .events_requested
            .iter()
            .any(|ty| ty == SESSION_REVOKED)
        && qid_core::oauth::cimd::parse_https(url).is_none()
    {
        return qid_http::error_response(bad_request(
            "CAEP session-revoked delivery requires an HTTPS URL",
        ));
    }
    if payload.transmitter_issuer.trim().is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream transmitter_issuer must not be empty",
        ));
    }
    if payload.transmitter_jwks.keys.is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream transmitter_jwks must contain at least one key",
        ));
    }
    if payload.audience.trim().is_empty() {
        return qid_http::error_response(bad_request("SSF stream audience must not be empty"));
    }
    let now = util::now_seconds();
    let stream = SsfStream {
        realm_id,
        stream_id: payload
            .stream_id
            .unwrap_or_else(|| ulid::Ulid::new().to_string()),
        delivery: payload.delivery,
        events_requested: payload.events_requested,
        outbound_transmission: payload.outbound_transmission,
        transmitter_issuer: payload.transmitter_issuer,
        transmitter_jwks: payload.transmitter_jwks,
        transmitter_alg: payload.transmitter_alg,
        audience: payload.audience,
        status: "active".to_string(),
    };
    let record = match stream_to_record(&stream, now) {
        Ok(record) => record,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) = state.repo.upsert_ssf_stream(&record).await {
        return qid_http::error_response(error);
    }
    (StatusCode::CREATED, Json(stream)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct SsfCreateStreamRequest {
    #[serde(default)]
    pub stream_id: Option<String>,
    pub delivery: DeliveryMethod,
    #[serde(default)]
    pub events_requested: Vec<String>,
    #[serde(default)]
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks: JwkSet,
    #[serde(default = "default_set_alg")]
    pub transmitter_alg: String,
    #[serde(default = "default_set_audience")]
    pub audience: String,
}

pub(super) fn default_set_alg() -> String {
    "ES256".to_string()
}

pub(super) fn default_set_audience() -> String {
    "qid-ssf".to_string()
}

pub(super) fn stream_to_record(stream: &SsfStream, now: u64) -> QidResult<SsfStreamRecord> {
    Ok(SsfStreamRecord {
        realm_id: stream.realm_id.clone(),
        stream_id: stream.stream_id.clone(),
        delivery_json: serde_json::to_value(&stream.delivery).map_err(|error| {
            internal_error(format!("failed to serialize SSF stream delivery: {error}"))
        })?,
        events_requested: stream.events_requested.clone(),
        outbound_transmission: stream.outbound_transmission,
        transmitter_issuer: stream.transmitter_issuer.clone(),
        transmitter_jwks_json: serde_json::to_value(&stream.transmitter_jwks).map_err(|error| {
            internal_error(format!("failed to serialize SSF stream JWKS: {error}"))
        })?,
        transmitter_alg: stream.transmitter_alg.clone(),
        audience: stream.audience.clone(),
        status: stream.status.clone(),
        created_at: now,
        updated_at: now,
    })
}

pub(super) fn record_to_stream(record: SsfStreamRecord) -> Option<SsfStream> {
    Some(SsfStream {
        realm_id: record.realm_id,
        stream_id: record.stream_id,
        delivery: serde_json::from_value(record.delivery_json).ok()?,
        events_requested: record.events_requested,
        outbound_transmission: record.outbound_transmission,
        transmitter_issuer: record.transmitter_issuer,
        transmitter_jwks: serde_json::from_value(record.transmitter_jwks_json).ok()?,
        transmitter_alg: record.transmitter_alg,
        audience: record.audience,
        status: record.status,
    })
}

pub(super) async fn get_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path(stream_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/ssf/stream/{stream_id}");
    if let Err(error) = require_ssf_stream_admin(&state, realm, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.get_ssf_stream(&realm.id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) => Json(stream).into_response(),
            None => qid_http::error_response(internal_error("stored SSF stream is malformed")),
        },
        Ok(None) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

pub(super) async fn get_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path((realm_id, stream_id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, Some(&realm_id)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm_id}/ssf/stream/{stream_id}");
    if let Err(error) = require_ssf_stream_admin(&state, realm, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.get_ssf_stream(&realm_id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) => Json(stream).into_response(),
            None => qid_http::error_response(internal_error("stored SSF stream is malformed")),
        },
        Ok(None) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

pub(super) async fn delete_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path(stream_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/ssf/stream/{stream_id}");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::DELETE, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.delete_ssf_stream(&realm.id, &stream_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

pub(super) async fn delete_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path((realm_id, stream_id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, Some(&realm_id)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm_id}/ssf/stream/{stream_id}");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::DELETE, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.delete_ssf_stream(&realm_id, &stream_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}
