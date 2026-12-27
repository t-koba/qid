use super::authzen::authenticate_authzen_adapter;
use super::policy::load_effective_policy;
use super::*;

// ---------------------------------------------------------------------------
// Authorization API 1.0 §8 search.
// ---------------------------------------------------------------------------
//
// Streaming keyset pagination over a sorted candidate universe. Each request
// evaluates only the suffix after the token cursor, in sorted order, until
// the page fills or the per-request scan budget runs out — never the whole
// universe. Responses carry no exact total, which would force full evaluation;
// continuation is positional.

/// Realm users by record ID and email.
pub const AUTHZEN_SEARCH_SUBJECT_TYPE_USER: &str = "user";
/// Realm service accounts by record ID and OAuth client ID.
pub const AUTHZEN_SEARCH_SUBJECT_TYPE_SERVICE_ACCOUNT: &str = "service_account";
/// Canonical resource type whose declared inventory is the realm's configured
/// OAuth resource servers (audiences plus resource indicators), used when
/// `authzen_resource_types` has no entry for it.
pub const AUTHZEN_SEARCH_RESOURCE_TYPE_RESOURCE_SERVER: &str = "resource_server";
// Missing pagination fields are optional; explicit null is not a value.
fn present_page_field<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// §8.2.1. Like evaluation, ignore unknown members.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthZenSearchPageRequest {
    #[serde(default, deserialize_with = "present_page_field")]
    pub token: Option<String>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub limit: Option<usize>,
}

/// §8.2.2 page descriptor. There is intentionally no exact `total`:
/// computing one would force evaluating the whole universe on every page
/// request. `count` is the number of results in this page; it may be smaller
/// than the requested limit when the scan budget ran out while candidates
/// remained (a partial page, which §8.2 allows). A non-empty `next_token`
/// resumes after the last evaluated candidate.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSearchPage {
    pub next_token: String,
    pub count: usize,
}

/// Authorization API 1.0 §8 subject search request. The searched subject
/// carries its type only: a present `id` is rejected, while a missing `type`
/// fails request-shape validation exactly like evaluation. Every other
/// entity is complete exactly as in evaluation. Unknown fields are ignored
/// per §10.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenSubjectSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenSubjectQuery>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// Authorization API 1.0 §8 resource search request, mirroring the subject
/// search shape with the searched resource carrying its type only.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenResourceSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenResourceQuery>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// Authorization API 1.0 §8 action search request: the action is searched, so
/// the field is omitted entirely and a present one is rejected. Subject and
/// resource are complete exactly as in evaluation.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthZenActionSearchRequest {
    #[serde(default)]
    pub subject: Option<AuthZenEntity>,
    #[serde(default)]
    pub action: Option<AuthZenAction>,
    #[serde(default)]
    pub resource: Option<AuthZenEntity>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub context: HashMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "present_page_field")]
    pub page: Option<AuthZenSearchPageRequest>,
}

/// The searched subject of a §8 subject search: type only, no identifier.
/// `properties` ride along on every candidate evaluation exactly as
/// evaluation consumes them; they filter nothing by themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenSubjectQuery {
    pub r#type: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

/// The searched resource of a §8 resource search: type only, no identifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenResourceQuery {
    pub r#type: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_preserved_string_map"
    )]
    pub properties: HashMap<String, serde_json::Value>,
}

/// Authorization API 1.0 §8 search response: the permitted members of the
/// searched dimension, with metadata when requested or truncated.
#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSearchResponse<T: Serialize> {
    pub results: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<AuthZenSearchPage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenSubjectSearchResult {
    pub r#type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenResourceSearchResult {
    pub r#type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthZenActionSearchResult {
    pub name: String,
}

pub(super) async fn authzen_search_subject<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenSubjectSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_subject(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub(super) async fn authzen_search_resource<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenResourceSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_resource(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub(super) async fn authzen_search_action<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AuthZenActionSearchRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_authzen_json_content_type(&headers) {
        return qid_http::error_response(e);
    }
    let auth = match authenticate_authzen_adapter(&headers, &state) {
        Ok(auth) => auth,
        Err(e) => return qid_http::error_response(e),
    };
    match do_authzen_search_action(&state, &req, &auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

/// Reject a §8 search whose required entities are absent, with the same
/// missing-entity shape error the single-evaluation endpoint reports.
fn authzen_search_missing(entities: &[(&str, bool)]) -> QidResult<()> {
    let missing: Vec<String> = entities
        .iter()
        .filter(|(_, present)| !present)
        .map(|(name, _)| (*name).to_string())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(QidError::BadRequest {
        message: format!(
            "the request body does not match the expected shape: missing {}",
            missing.join(", ")
        ),
    })
}

/// Borrow an entity whose presence the caller just validated. The missing
/// case is unreachable; it surfaces as an internal error, never a 400.
fn search_present<'a, T>(value: Option<&'a T>, entity: &str) -> QidResult<&'a T> {
    value.ok_or_else(|| QidError::Internal {
        message: format!("AuthZEN {entity} validated present but missing"),
    })
}

// Current-thread Tokio tests count IDs returned by storage and policy trials.
#[cfg(test)]
thread_local! {
    pub(super) static SEARCH_FETCH_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SEARCH_EVALUATION_COUNT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

pub(super) struct SearchPagination {
    requested: bool,
    limit: usize,
    scan_max: usize,
    fingerprint: [u8; 32],
    cursor: Option<String>,
}

impl SearchPagination {
    pub(super) fn new(
        page: Option<&AuthZenSearchPageRequest>,
        max: usize,
        scan_max: usize,
        auth: &AdapterAuthentication,
        query: impl Serialize,
    ) -> QidResult<Self> {
        let limit = page.and_then(|p| p.limit);
        // Zero cannot advance a continuation with an unchanged limit.
        if limit == Some(0) {
            return Err(QidError::BadRequest {
                message: "AuthZEN page.limit must allow progress".into(),
            });
        }
        let mut capabilities: Vec<_> = auth.capabilities.iter().collect();
        capabilities.sort_unstable();
        let effective_limit = limit.unwrap_or(max).min(max);
        let mut binding = serde_json::json!([
            auth.realm_id,
            auth.tenant_id,
            capabilities,
            query,
            limit,
            effective_limit,
            scan_max
        ]);
        binding.sort_all_objects();
        let fingerprint = qid_core::util::sha256(binding.to_string());
        let cursor = page
            .and_then(|p| p.token.as_ref())
            .map(|token| {
                qid_core::util::base64_url_decode(token)
                    .and_then(|bytes| {
                        String::from_utf8(bytes.strip_prefix(&fingerprint)?.to_vec()).ok()
                    })
                    .filter(|id| !id.is_empty())
                    .ok_or_else(Self::invalid_token)
            })
            .transpose()?;
        Ok(Self {
            requested: page.is_some(),
            limit: effective_limit,
            scan_max,
            fingerprint,
            cursor,
        })
    }

    fn invalid_token() -> QidError {
        QidError::BadRequest {
            message: "AuthZEN page.token is invalid or stale".into(),
        }
    }

    /// Resume offset in the sorted candidate universe: the first candidate
    /// strictly after the cursor, or the start for a first page. The cursor
    /// names a candidate position, not a permit: a denied or since-deleted
    /// candidate resumes positionally without error (searches are non-atomic
    /// per §8.2), so the token needs no membership recheck.
    fn start_index(&self, candidates: &[String]) -> usize {
        match self.cursor.as_deref() {
            None => 0,
            Some(cursor) => candidates.partition_point(|candidate| candidate.as_str() <= cursor),
        }
    }

    /// Close the page. A page descriptor is present when the client asked for
    /// one or when candidates remain for a later page (the §8.2 MAY); a fully
    /// evaluated first page with no continuation omits it. `last_evaluated`
    /// is the cursor the continuation resumes after; it is always `Some`
    /// when `complete` is false.
    pub(super) fn finish(
        self,
        count: usize,
        last_evaluated: Option<String>,
        complete: bool,
    ) -> QidResult<Option<AuthZenSearchPage>> {
        if !self.requested && complete {
            return Ok(None);
        }
        let next_token = if complete {
            String::new()
        } else {
            let cursor = last_evaluated.ok_or_else(|| QidError::Internal {
                message: "AuthZEN search closed a continued page without a cursor".to_string(),
            })?;
            qid_core::util::base64_url_encode(
                &[self.fingerprint.as_slice(), cursor.as_bytes()].concat(),
            )
        };
        Ok(Some(AuthZenSearchPage { next_token, count }))
    }
}

/// Evaluate sorted `candidates` from `start` in order until the page holds
/// `limit` permits, the per-request `scan_max` evaluation budget runs out, or
/// the universe is exhausted — whichever comes first. Returns the permits in
/// sorted order, the last evaluated candidate (the resume cursor), and whether
/// the universe was exhausted. No separate probe evaluation is needed to
/// decide continuation: the cursor plus the exhaustion flag carry it.
///
/// Cost per request is at most `scan_max` evaluations — and at most `limit`
/// when permits are dense, since evaluation stops as soon as the page fills.
/// Sparse permits can still scan `scan_max` candidates per page; pages advance
/// monotonically because every page resumes strictly after the previously
/// evaluated suffix.
async fn stream_search_permits<F, Fut>(
    candidates: &[String],
    start: usize,
    limit: usize,
    scan_max: usize,
    mut evaluate: F,
) -> QidResult<(Vec<String>, Option<String>, bool)>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = QidResult<bool>>,
{
    let mut permits = Vec::new();
    let mut evaluated = 0usize;
    let mut index = start.min(candidates.len());
    while index < candidates.len() && permits.len() < limit && evaluated < scan_max {
        let candidate = candidates[index].clone();
        #[cfg(test)]
        SEARCH_EVALUATION_COUNT.set(SEARCH_EVALUATION_COUNT.get() + 1);
        if evaluate(candidate.clone()).await? {
            permits.push(candidate);
        }
        evaluated += 1;
        index += 1;
    }
    let last_evaluated = (evaluated > 0).then(|| candidates[index - 1].clone());
    Ok((permits, last_evaluated, index == candidates.len()))
}

async fn do_authzen_search_subject<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenSubjectSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenSubjectSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("action", req.action.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    let query = search_present(req.subject.as_ref(), "subject")?;
    if query.id.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN subject.id must not be present in a subject search".to_string(),
        });
    }
    if query.r#type.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "AuthZEN subject.type must not be empty".to_string(),
        });
    }
    let action = search_present(req.action.as_ref(), "action")?;
    let resource = search_present(req.resource.as_ref(), "resource")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed action or resource fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(AuthZenEntity {
            r#type: query.r#type.clone(),
            id: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        action: Some(action.clone()),
        resource: Some(resource.clone()),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "subject",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    // One extra ID distinguishes exhaustion from a budget cut without a trial.
    let fetch = scan_max.checked_add(1).ok_or_else(|| QidError::Internal {
        message: "AuthZEN scan budget leaves no room for a continuation probe".into(),
    })?;
    let after = pagination.cursor.as_deref();
    // Subject types are qid's own kinds: only `user` and `service_account`
    // name an enumerable inventory, under their canonical type. Any other
    // requested type has no members in qid's subject model, so it returns
    // empty rather than relabeling another kind's identifiers. Each branch
    // is already distinct, so merging the (at most two) branches suffices.
    let mut candidates = Vec::new();
    match query.r#type.as_str() {
        AUTHZEN_SEARCH_SUBJECT_TYPE_USER => {
            let realm = auth.realm_id.clone().into();
            candidates.extend(state.repo.list_user_ids_after(&realm, after, fetch).await?);
            candidates.extend(
                state
                    .repo
                    .list_user_emails_after(&realm, after, fetch)
                    .await?,
            );
        }
        AUTHZEN_SEARCH_SUBJECT_TYPE_SERVICE_ACCOUNT => {
            candidates.extend(
                state
                    .repo
                    .list_service_account_ids_after(&auth.realm_id, after, fetch)
                    .await?,
            );
            candidates.extend(
                state
                    .repo
                    .list_service_account_client_ids_after(&auth.realm_id, after, fetch)
                    .await?,
            );
        }
        _ => {}
    }
    candidates.sort_unstable();
    candidates.dedup();
    candidates.truncate(fetch);
    #[cfg(test)]
    SEARCH_FETCH_COUNT.set(SEARCH_FETCH_COUNT.get() + candidates.len());
    let policy_engine = load_effective_policy(state, &auth.realm_id).await?.engine;
    let engine = &policy_engine;
    let (ids, last_evaluated, complete) = stream_search_permits(
        &candidates,
        0,
        pagination.limit,
        pagination.scan_max,
        |id| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(AuthZenEntity {
                    r#type: query.r#type.clone(),
                    id,
                    properties: query.properties.clone(),
                }),
                action: Some(action.clone()),
                resource: Some(resource.clone()),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(ids.len(), last_evaluated, complete)?;
    let results = ids
        .into_iter()
        .map(|id| AuthZenSubjectSearchResult {
            r#type: query.r#type.clone(),
            id,
        })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

async fn do_authzen_search_resource<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenResourceSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenResourceSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("action", req.action.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    let query = search_present(req.resource.as_ref(), "resource")?;
    if query.id.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN resource.id must not be present in a resource search".to_string(),
        });
    }
    if query.r#type.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "AuthZEN resource.type must not be empty".to_string(),
        });
    }
    let subject = search_present(req.subject.as_ref(), "subject")?;
    let action = search_present(req.action.as_ref(), "action")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed subject or action fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(subject.clone()),
        action: Some(action.clone()),
        resource: Some(AuthZenEntity {
            r#type: query.r#type.clone(),
            id: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "resource",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    let candidates = authzen_resource_candidates(&state.config, &auth.realm_id, &query.r#type);
    let start = pagination.start_index(&candidates);
    let policy_engine = load_effective_policy(state, &auth.realm_id).await?.engine;
    let engine = &policy_engine;
    let (ids, last_evaluated, complete) = stream_search_permits(
        &candidates,
        start,
        pagination.limit,
        pagination.scan_max,
        |id| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(subject.clone()),
                action: Some(action.clone()),
                resource: Some(AuthZenEntity {
                    r#type: query.r#type.clone(),
                    id,
                    properties: query.properties.clone(),
                }),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(ids.len(), last_evaluated, complete)?;
    let results = ids
        .into_iter()
        .map(|id| AuthZenResourceSearchResult {
            r#type: query.r#type.clone(),
            id,
        })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

async fn do_authzen_search_action<R: Repository>(
    state: &SharedState<R>,
    req: &AuthZenActionSearchRequest,
    auth: &AdapterAuthentication,
) -> QidResult<AuthZenSearchResponse<AuthZenActionSearchResult>> {
    authzen_search_missing(&[
        ("subject", req.subject.is_some()),
        ("resource", req.resource.is_some()),
    ])?;
    if req.action.is_some() {
        return Err(QidError::BadRequest {
            message: "AuthZEN action must not be present in an action search".to_string(),
        });
    }
    let subject = search_present(req.subject.as_ref(), "subject")?;
    let resource = search_present(req.resource.as_ref(), "resource")?;
    // Validate the fixed entities once with the same mapping evaluation
    // uses, so a malformed subject or resource fails even with no candidates.
    authzen_policy_context(&AuthZenEvaluationRequest {
        subject: Some(subject.clone()),
        action: Some(AuthZenAction {
            name: "authzen-search-probe".to_string(),
            properties: HashMap::new(),
        }),
        resource: Some(resource.clone()),
        context: req.context.clone(),
        evaluations: None,
        options: None,
    })?;
    let max = state.config.server.paths.authzen_search_max;
    let scan_max = state.config.server.paths.authzen_search_scan_max;
    let pagination = SearchPagination::new(
        req.page.as_ref(),
        max,
        scan_max,
        auth,
        (
            "action",
            &req.subject,
            &req.action,
            &req.resource,
            &req.context,
        ),
    )?;
    let candidates = authzen_action_candidates(state, &auth.realm_id).await?;
    let start = pagination.start_index(&candidates);
    let policy_engine = load_effective_policy(state, &auth.realm_id).await?.engine;
    let engine = &policy_engine;
    let (names, last_evaluated, complete) = stream_search_permits(
        &candidates,
        start,
        pagination.limit,
        pagination.scan_max,
        |name| {
            let trial = AuthZenEvaluationRequest {
                subject: Some(subject.clone()),
                action: Some(AuthZenAction {
                    name,
                    properties: HashMap::new(),
                }),
                resource: Some(resource.clone()),
                context: req.context.clone(),
                evaluations: None,
                options: None,
            };
            async move { Ok(authzen_permit(engine, &trial).await?.0) }
        },
    )
    .await?;
    let page = pagination.finish(names.len(), last_evaluated, complete)?;
    let results = names
        .into_iter()
        .map(|name| AuthZenActionSearchResult { name })
        .collect();
    Ok(AuthZenSearchResponse { results, page })
}

/// Resource universe for §8 resource search: the identifiers declared under
/// the requested type in the realm's `protocols.oauth.authzen_resource_types`
/// mapping, sorted and deduplicated. A requested type with no mapping entry
/// enumerates empty rather than relabeling another type's identifiers, with
/// one canonical exception: unmapped `resource_server` falls back to the
/// realm's configured OAuth resource servers (audiences plus resource
/// indicators), the inventory existing deployments already have before any
/// mapping is declared. An explicit `resource_server` mapping entry wins.
fn authzen_resource_candidates(
    config: &QidConfig,
    realm_id: &str,
    requested_type: &str,
) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(realm) = config.realms.iter().find(|realm| realm.id == realm_id) {
        if let Some(identifiers) = realm
            .protocols
            .oauth
            .authzen_resource_types
            .get(requested_type)
        {
            candidates.extend(identifiers.iter().cloned());
        } else if requested_type == AUTHZEN_SEARCH_RESOURCE_TYPE_RESOURCE_SERVER {
            for server in &realm.protocols.oauth.resource_servers {
                candidates.push(server.audience.clone());
                candidates.extend(server.resources.iter().cloned());
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

/// Action universe for §8 action search: the distinct concrete action names
/// in the realm's active policy bundle, sorted. Without
/// a bundle there is nothing to enumerate, so the universe is empty. Every
/// candidate is verified through the shared evaluation core, so each
/// returned name genuinely permits for the given subject and resource.
async fn authzen_action_candidates<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<Vec<String>> {
    let active = state
        .repo
        .get_active_policy_bundle(&realm_id.to_string().into())
        .await?;
    let Some(bundle) = active else {
        return Ok(Vec::new());
    };
    let policy: qid_policy::PolicyBundle = serde_json::from_value(bundle.compiled_json.clone())
        .map_err(|e| QidError::Config {
            message: format!("invalid policy bundle: {e}"),
        })?;
    Ok(policy.named_actions())
}
