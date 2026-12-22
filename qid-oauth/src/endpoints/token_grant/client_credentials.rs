use super::*;

pub async fn client_credentials_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    // The client is the one the token endpoint already resolved, so the
    // grant reads it no second time.
    let client_id = client.client_id.as_str();
    let realm_id = client.realm_id.clone();
    let realm_cfg = state
        .config
        .realms
        .iter()
        .find(|r| r.id == realm_id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("realm {realm_id}"),
        })?;
    let issuer = realm_cfg.issuer.clone();
    let default_scope = realm_cfg.protocols.oauth.default_scope.clone();

    let sa = resolve_service_account(state, &realm_id, client_id).await?;

    let service_user = User {
        id: sa.id.clone(),
        realm_id: sa.realm_id.clone(),
        email: None,
        email_verified: false,
        display_name: sa.description.clone(),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };

    // Persist the service user so FK constraints on access_tokens.user_id are satisfied.
    if state.repo.get_user_by_id(&service_user.id).await?.is_none() {
        state.repo.create_user(&service_user).await?;
    }

    let scopes = req
        .scope
        .as_deref()
        .map(|s| s.split(' ').map(String::from).collect())
        .unwrap_or_else(|| vec![default_scope]);
    let resources = req.resource.iter().cloned().collect::<Vec<_>>();
    if let Some(details) = &req.authorization_details {
        qid_core::oauth::validate_authorization_details(details)?;
    }
    let audiences = req
        .audience
        .as_deref()
        .map(|value| {
            value
                .split(' ')
                .filter(|part| !part.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let audiences =
        qid_core::oauth::resolve_token_audience(realm_cfg, &audiences, &resources, &scopes, cnf)?;
    let pairwise_subject =
        crate::endpoints::token::pairwise_sub_override(realm_cfg, client, &service_user.id)?;

    let (access_token, access_expires_at) = issue_access_token(
        state,
        &issuer,
        &service_user,
        client_id,
        &realm_id,
        &scopes,
        TokenIssueClaims {
            audience: Some(&audiences),
            resource: Some(&resources),
            authorization_details: req.authorization_details.as_ref(),
            cnf,
            auth_time: Some(qid_core::util::now_seconds()),
            acr: None,
            amr: None,
            nonce: None,
            act: None,
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
        },
        pairwise_subject.as_deref(),
        Some(&client.id),
    )
    .await?;

    log_token_issued(&realm_id, &sa.id);

    Ok(TokenResponse {
        access_token,
        token_type: access_token_type_for_cnf(cnf).to_string(),
        expires_in: access_expires_at.saturating_sub(qid_core::util::now_seconds()),
        refresh_token: None,
        refresh_token_timeout: None,
        authorization_expires_in: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: None,
    })
}

async fn resolve_service_account<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    client_id: &str,
) -> QidResult<ServiceAccount> {
    let sa = match state
        .repo
        .get_service_account_by_client_id(realm_id, client_id)
        .await?
    {
        Some(sa) => sa,
        None => {
            let mut sa = ServiceAccount {
                id: format!("service:{client_id}"),
                client_id: client_id.to_string(),
                realm_id: realm_id.to_string(),
                description: None,
                created_at: qid_core::util::now_seconds(),
            };
            let repo = &*state.repo;
            #[cfg(test)]
            let repo = tests::ObservedServiceAccount(repo);
            match repo.create_service_account(&sa).await {
                Ok(()) => sa,
                Err(QidError::Conflict { .. }) => {
                    if let Some(existing) = state
                        .repo
                        .get_service_account_by_client_id(realm_id, client_id)
                        .await?
                    {
                        existing
                    } else {
                        sa.id = format!("service2:{}:{}:{}", realm_id.len(), realm_id, client_id);
                        match repo.create_service_account(&sa).await {
                            Ok(()) => sa,
                            Err(err @ QidError::Conflict { .. }) => state
                                .repo
                                .get_service_account_by_client_id(realm_id, client_id)
                                .await?
                                .ok_or(err)?,
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };
    Ok(sa)
}

pub(crate) async fn revoke_reused_family(
    repo: &impl TokenRepository,
    family: &TokenFamily,
) -> QidError {
    metrics::counter!("qid_refresh_reuse_detected_total").increment(1);
    if let Err(err) = repo.revoke_token_family(&family.id, &family.realm_id).await {
        tracing::warn!(error = %err, family_id = %family.id, "revoke_token_family failed after refresh reuse detection");
    }
    QidError::Unauthorized {
        message: "invalid refresh token".to_string(),
    }
}
