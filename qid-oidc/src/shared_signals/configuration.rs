use super::*;

pub(super) async fn ssf_configuration(
    State(state): State<Arc<SharedState<impl Repository>>>,
) -> impl IntoResponse {
    ssf_configuration_response(&state, None)
}

pub(super) async fn ssf_configuration_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    ssf_configuration_response(&state, Some(&realm))
}

pub(super) fn ssf_configuration_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> axum::response::Response {
    let realm = match ssf_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let jwks_uri = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.jwks
    );
    let events_path = if realm_id.is_some() {
        format!("/realms/{}/ssf/events", realm.id)
    } else {
        "/ssf/events".to_string()
    };
    let mut events_supported: BTreeSet<String> = BTreeSet::new();
    for evt in CAEP_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    for evt in RISC_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    for evt in SCIM_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    Json(SsfStreamConfiguration {
        issuer,
        jwks_uri,
        delivery_methods_supported: vec![DeliveryMethod::HttpPost {
            url: format!(
                "{}{}",
                state.plan.public_base_url.trim_end_matches('/'),
                events_path
            ),
            authorization_header_name: None,
        }],
        events_supported: events_supported.iter().cloned().collect(),
        events_delivered: events_supported.iter().cloned().collect(),
        default_subjects_supported: vec!["iss".to_string(), "sub".to_string()],
    })
    .into_response()
}

pub(super) fn ssf_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: Option<&str>,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    if let Some(realm_id) = realm_id {
        return state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == realm_id)
            .ok_or_else(|| not_found(format!("realm {realm_id}")));
    }
    let mut realms = state.config.realms.iter();
    let Some(first) = realms.next() else {
        return Err(bad_request("no realm is configured"));
    };
    if realms.next().is_some() {
        return Err(bad_request(
            "global SSF metadata is ambiguous for multiple realms; use realm-scoped SSF endpoints",
        ));
    }
    let global_issuer = state.plan.public_base_url.trim_end_matches('/');
    if first.issuer.trim_end_matches('/') != global_issuer {
        return Err(bad_request(
            "global SSF metadata is only available when the realm issuer matches server.public_base_url; use realm-scoped SSF endpoints",
        ));
    }
    Ok(first)
}
