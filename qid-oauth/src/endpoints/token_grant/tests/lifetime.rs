use super::*;

#[tokio::test]
async fn pair_response_reports_only_remaining_access_lifetime() {
    let (state, repo) = setup_state().await;
    let client = refresh_test_client("registration", "client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("timing-user");
    repo.create_user(&user).await.unwrap();
    let pair = issue_token_pair(
        &state,
        "https://id.example.com",
        &user,
        "client",
        "test",
        "registration",
        &[],
        TokenIssueClaims::default(),
        None,
        None,
    )
    .await
    .unwrap();
    let stored = state
        .repo
        .get_access_token(&pair.access_jti)
        .await
        .unwrap()
        .unwrap();
    let expiry = stored.expires_at;
    let later = stored.issued_at + 7;
    assert!(later < expiry);
    for now in [later, expiry, expiry + 1] {
        let response = TokenResponse::from_pair(pair.clone(), None, None, &[], now);
        assert_eq!(response.expires_in, expiry.saturating_sub(now));
        let claims = state
            .signer
            .decode_signature_only(&response.access_token)
            .unwrap()
            .claims;
        assert_eq!(claims.exp, Some(expiry as usize));
    }
}

#[tokio::test]
async fn refresh_rotation_never_extends_past_initial_deadline() {
    // RFC 10017 section 6.3.2.3: rotation must not extend past the
    // initial expiration. Issued 1000s ago under a 3600s lifetime while
    // the realm TTL is 86400s: both replacements still end at the
    // original deadline.
    let now = util::now_seconds();
    let deadline = now + 2600;
    let (state, _, client, _, token_1) =
        setup_refresh_case("deadline", now - 1000, Some(deadline), None).await;
    let before_refresh = util::now_seconds();
    let rotated = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    let after_refresh = util::now_seconds();
    let refresh_token = rotated.refresh_token.as_ref().unwrap();
    assert_eq!(decode_exp(&state, refresh_token), deadline as usize);
    assert_eq!(assert_access_lifetime(&state, &rotated).await, deadline);
    assert!(
        before_refresh <= after_refresh && after_refresh < deadline,
        "refresh must complete within the measured validity interval"
    );
    assert!(rotated.expires_in >= deadline - after_refresh);
    assert!(rotated.expires_in <= deadline - before_refresh);
}

#[tokio::test]
async fn refresh_rejects_expired_family_without_rotating() {
    // At the deadline redemption fails without creating tokens or
    // rotating the hash, and expiry alone revokes nothing.
    let now = util::now_seconds();
    let (state, repo, client, family, token) =
        setup_refresh_case("expired", now - 90000, Some(now - 10), None).await;
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "expired family must be rejected, got {err:?}"
    );
    let after = get_family(&repo, &family.id).await;
    assert_eq!(
        after.current_refresh_hash, before,
        "expired redemption must not rotate"
    );
    assert!(!after.revoked, "expiry alone revokes nothing");
}

#[tokio::test]
async fn rotation_near_deadline_shrinks_both_values() {
    // Remaining family lifetime below the TTL: both reported values
    // shrink to the remaining lifetime, with timeout <= authorization.
    let now = util::now_seconds();
    let deadline = now + 600;
    let (state, _, client, _, token) =
        setup_refresh_case("near-deadline", now - 100, Some(deadline), None).await;
    let before = util::now_seconds();
    let rotated = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    let timeout = rotated.refresh_token_timeout.unwrap();
    let authorization = rotated.authorization_expires_in.unwrap();
    assert!(rotated.refresh_token.is_some());
    assert!(timeout >= deadline.saturating_sub(after));
    assert!(timeout <= deadline.saturating_sub(before));
    assert!(authorization >= deadline.saturating_sub(after));
    assert!(authorization <= deadline.saturating_sub(before));
    assert_eq!(timeout, authorization);
    assert!(timeout <= authorization);
    // The signed replacement refresh token exp matches the timeout.
    let refresh_exp = decode_exp(&state, rotated.refresh_token.as_ref().unwrap()) as u64;
    let measured = util::now_seconds();
    assert!(refresh_exp.saturating_sub(measured) <= timeout);
    assert!(refresh_exp >= measured);
}

#[tokio::test]
async fn rotation_mid_life_reports_full_idle_window() {
    // Remaining family lifetime above the TTL: the idle window stays at
    // the full TTL while authorization reflects the remaining lifetime.
    let now = util::now_seconds();
    let ttl = test_helpers::test_config().realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds;
    let deadline = now + ttl + 10_000;
    let (state, _, client, _, token) =
        setup_refresh_case("mid-life", now, Some(deadline), None).await;
    let before = util::now_seconds();
    let rotated = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    assert_access_lifetime(&state, &rotated).await;
    // Response-time sampling can legitimately report TTL minus the
    // measured elapsed seconds; bound rather than exact-match.
    let timeout = rotated.refresh_token_timeout.unwrap();
    let elapsed = after.saturating_sub(before);
    assert!(timeout <= ttl, "timeout {timeout} exceeds TTL {ttl}");
    assert!(
        timeout >= ttl.saturating_sub(elapsed),
        "timeout {timeout} below TTL {ttl} minus measured elapsed {elapsed}"
    );
    let authorization = rotated.authorization_expires_in.unwrap();
    assert!(authorization >= deadline.saturating_sub(after));
    assert!(authorization <= deadline.saturating_sub(before));
    assert!(rotated.refresh_token_timeout.unwrap() <= authorization);
}
