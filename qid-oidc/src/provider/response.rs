use super::*;

pub(super) fn form_post_response(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let fields: String = params
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}" />"#,
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    let html = format!(
        r#"<!doctype html><html><body><form method="POST" action="{}">{fields}</form><script>document.forms[0].submit();</script></body></html>"#,
        html_escape(redirect_uri)
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

/// Append response parameters to a registered redirect URI without parsing
/// or normalizing it: registration uses exact string matching.
pub(super) fn redirect_with_query(redirect_uri: &str, query: &str) -> String {
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{query}")
}

pub(super) fn authorization_issuer<'a, R: Repository>(
    state: &'a SharedState<R>,
    client: &Client,
) -> &'a str {
    state
        .realm(&client.realm_id)
        .map(|realm| realm.issuer.as_str())
        .unwrap_or(&state.plan.public_base_url)
}

pub(super) fn authorization_error_response<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    error: &str,
    description: &str,
) -> Response {
    if req.response_mode.as_deref() == Some("jwt") {
        match sign_jarm_response(
            state,
            req,
            client,
            vec![
                (
                    "error".to_string(),
                    serde_json::Value::String(error.to_string()),
                ),
                (
                    "error_description".to_string(),
                    serde_json::Value::String(description.to_string()),
                ),
            ],
        ) {
            Ok(response) => {
                let redirect_url = redirect_with_query(
                    &req.redirect_uri,
                    &format!("response={}", urlencoding::encode(&response)),
                );
                return Redirect::temporary(&redirect_url).into_response();
            }
            Err(e) => return qid_http::error_response(e),
        }
    }
    let mut params = vec![("error", error), ("error_description", description)];
    if let Some(state_param) = req.state.as_deref() {
        params.push(("state", state_param));
    }
    params.push(("iss", authorization_issuer(state, client)));
    if req.response_mode.as_deref() == Some("form_post") {
        return form_post_response(&req.redirect_uri, &params);
    }
    let query = params
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencoding::encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    Redirect::temporary(&redirect_with_query(&req.redirect_uri, &query)).into_response()
}

pub(super) fn sign_jarm_response<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    entries: Vec<(String, serde_json::Value)>,
) -> QidResult<String> {
    let issuer = authorization_issuer(state, client).to_string();
    let now = qid_core::util::now_seconds();
    let mut extra = HashMap::new();
    for (key, value) in entries {
        extra.insert(key, value);
    }
    if let Some(state_param) = &req.state {
        extra.insert(
            "state".to_string(),
            serde_json::Value::String(state_param.clone()),
        );
    }
    let response = state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: None,
            aud: Some(Audience::single(req.client_id.clone())),
            exp: Some((now + 60) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some(format!("jarm_{}", ulid::Ulid::new())),
            extra,
        })
        .map_err(|e| QidError::Crypto {
            message: format!("failed to sign authorization response: {e}"),
        })?;
    Ok(response)
}

pub(super) async fn authorization_response_redirect<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    code: &str,
    dpop_header: Option<&str>,
) -> QidResult<Response> {
    if req.response_mode.as_deref() == Some("jwt") {
        let mut entries = vec![(
            "code".to_string(),
            serde_json::Value::String(code.to_string()),
        )];
        // Embed a best-effort `apv` hint when one was resolved from the
        // authorize/PAR request's DPoP header or registered JWK. The header
        // value is not proof-verified here, and the hint is not bound to the
        // key used at the token endpoint; clients must not treat it as a
        // sender-constraint assertion. docs/standards.md remains authoritative
        // for what qid does and does not claim.
        if let Some(apv) = req
            .dpop_apv
            .clone()
            .or_else(|| dpop_apv_for_request(client, dpop_header))
        {
            entries.push(("apv".to_string(), serde_json::Value::String(apv)));
        }
        let response = sign_jarm_response(state, req, client, entries)?;
        // JARM carries all response parameters, including `iss`, inside the
        // signed JWT. RFC 9207 §2.4 treats the JWT `iss` claim as satisfying
        // issuer identification, so no extra external `iss` is appended.
        let redirect_url = redirect_with_query(
            &req.redirect_uri,
            &format!("response={}", urlencoding::encode(&response)),
        );
        return Ok(Redirect::temporary(&redirect_url).into_response());
    }

    let issuer = authorization_issuer(state, client);

    if req.response_mode.as_deref() == Some("form_post") {
        let mut params = vec![("code", code), ("iss", issuer)];
        if let Some(state) = &req.state {
            params.push(("state", state));
        }
        return Ok(form_post_response(&req.redirect_uri, &params));
    }

    let mut redirect_url = redirect_with_query(
        &req.redirect_uri,
        &format!("code={}", urlencoding::encode(code)),
    );
    // RFC 9207 §2.1: include the same issuer identifier as discovery and errors.
    redirect_url.push_str(&format!("&iss={}", urlencoding::encode(issuer)));
    if let Some(state_param) = &req.state {
        redirect_url.push_str(&format!("&state={}", urlencoding::encode(state_param)));
    }
    Ok(Redirect::temporary(&redirect_url).into_response())
}

/// Build a best-effort JWK thumbprint hint for the JARM `apv` claim.
///
/// This is not a sender-constraint check: the DPoP header's signature,
/// htm/htu, nonce and freshness are not verified here, and the result is
/// not compared with any key presented later at the token endpoint. A
/// client must not infer that `apv` proves the response was produced for
/// the same key that will prove possession of the authorization code.
///
/// The hint uses two sources, in priority order:
///   1. The JWK in the `DPoP` header of the authorize or PAR request,
///      hashed without validating the proof (RFC 9449 §4.1 defines the
///      header; §10 defines code binding, which qid does not implement).
///   2. The first JWK in registered client metadata, as a static fallback.
///
/// No FAPI message-signing conformance is claimed; see docs/standards.md.
pub(super) fn dpop_apv_for_request(client: &Client, dpop_header: Option<&str>) -> Option<String> {
    if let Some(proof) = dpop_header
        && let Some(jwt_thumbprint) = extract_dpop_jkt_from_proof(proof)
    {
        return Some(jwt_thumbprint);
    }
    if let Some(jwks) = client.jwks.as_object()
        && let Some(keys) = jwks.get("keys").and_then(|v| v.as_array())
    {
        for key in keys {
            if let Some(thumbprint) = qid_core::jwk::thumbprint(key) {
                return Some(thumbprint);
            }
        }
    }
    None
}

pub(super) fn extract_dpop_jkt_from_proof(proof: &str) -> Option<String> {
    use qid_oauth::dpop::dpop_jkt_from_proof;
    dpop_jkt_from_proof(proof).ok()
}
