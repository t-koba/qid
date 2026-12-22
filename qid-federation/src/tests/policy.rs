use super::*;

/// Sign a four-statement fixture with a common test key.
fn signed_policy_chain(mut chain: Vec<EntityStatement>) -> (Vec<String>, Vec<TrustAnchor>, u64) {
    let (signer, jwks) = es256_issuer("fed-policy-test");
    let now = util::now_seconds();
    for statement in &mut chain {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    chain[0].trust_marks[0].trust_mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = chain
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
        ..trust_anchor()
    }];
    (signed_chain, anchors, now)
}

fn validate_policy_chain(
    chain: Vec<EntityStatement>,
) -> Result<OpenIdRelyingPartyMetadata, QidError> {
    let (tokens, anchors, now) = signed_policy_chain(chain);
    Ok(
        validate_signed_trust_chain("https://rp.example", &tokens, &anchors, now, 5)?
            .effective_openid_relying_party
            .unwrap(),
    )
}

fn rp_policy(parameters: Value) -> Option<Value> {
    Some(serde_json::json!({"openid_relying_party": parameters}))
}

#[test]
fn signed_policy_value_merges_only_when_equal_and_null_removes() {
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(serde_json::json!({
        "redirect_uris": {"value": ["https://rp.example/new"]},
        "grant_types": {"value": null}
    }));
    chain[1].metadata_policy = chain[2].metadata_policy.clone();
    let effective = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(effective.redirect_uris.unwrap(), ["https://rp.example/new"]);
    assert!(effective.grant_types.is_none());
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"redirect_uris":{"value":["https://rp.example/other"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
}

#[test]
fn signed_policy_checks_redirect_host_after_value() {
    let mut chain = full_chain();
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"redirect_uris":{"value":["https://evil.example/cb"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "redirect_host_not_allowed");
}

#[test]
fn signed_policy_noncritical_extensions_are_ignored_but_critical_names_apply_chain_wide() {
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(serde_json::json!({"grant_types":{
        "extension": true, "value":["refresh_token"]
    }}));
    chain[2].metadata_policy_crit = ["value", "add", "one_of", "superset_of"]
        .map(String::from)
        .to_vec();
    assert_eq!(
        validate_policy_chain(chain.clone())
            .unwrap()
            .grant_types
            .unwrap(),
        ["refresh_token"]
    );
    for (index, name) in ["unused", "extension", "unused", "extension"]
        .into_iter()
        .enumerate()
    {
        let mut critical = chain.clone();
        critical[index].metadata_policy_crit.push(name.into());
        let err = validate_policy_chain(critical).unwrap_err();
        assert_eq!(
            federation_error_code(&err),
            "metadata_policy_unknown_operator"
        );
    }
}

#[test]
fn signed_policy_add_unions_in_order_before_default() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({
        "grant_types":{"add":["refresh_token","authorization_code"]},
        "scope":{"add":["openid","email"],"default":"ignored"}
    }));
    chain[1].metadata_policy = rp_policy(json!({
        "grant_types":{"add":["refresh_token","client_credentials"]},
        "scope":{"add":["email","profile"],"superset_of":["profile"]}
    }));
    let rp = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(
        rp.grant_types.unwrap(),
        ["authorization_code", "refresh_token", "client_credentials"]
    );
    assert_eq!(rp.scope.as_deref(), Some("openid email profile"));
    let leaf = chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap();
    leaf.grant_types = None;
    leaf.scope = Some("phone openid".into());
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(
        rp.grant_types.unwrap(),
        ["refresh_token", "authorization_code", "client_credentials"]
    );
    assert_eq!(rp.scope.as_deref(), Some("phone openid email profile"));
}

#[test]
fn signed_policy_one_of_intersects_provider_issuer_choices() {
    use serde_json::json;
    let issuer = "https://rp.example";
    let other = "https://other.example";
    let policy = |operators: Value| Some(json!({"openid_provider":{"issuer":operators}}));
    let mut chain = full_chain();
    let provider = |issuer| {
        Some(OpenIdProviderMetadata {
            issuer,
            jwks_uri: None,
        })
    };
    chain[0].metadata.as_mut().unwrap().openid_provider = provider(Some(issuer.into()));
    chain[2].metadata_policy = policy(json!({"one_of":[issuer,"https://upper.example"]}));
    chain[1].metadata_policy = policy(json!({"one_of":[other,issuer]}));
    validate_policy_chain(chain.clone()).unwrap();

    chain[0].metadata.as_mut().unwrap().openid_provider = provider(None);
    chain[1].metadata_policy = policy(json!({"one_of":[other,issuer],"default":issuer}));
    validate_policy_chain(chain.clone()).unwrap();
    let resolved = apply_superior_metadata_policies(&chain).unwrap();
    assert_eq!(
        resolved.openid_provider.unwrap().issuer.as_deref(),
        Some(issuer)
    );

    for operators in [
        json!({"one_of":[other,issuer],"default":other}),
        json!({"one_of":[other]}),
    ] {
        chain[1].metadata_policy = policy(operators);
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_one_of_on_omitted_arrays() {
    let mut chain = full_chain();
    let rp = chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap();
    rp.grant_types = None;
    rp.redirect_uris = None;
    for claim in ["grant_types", "redirect_uris"] {
        chain[2].metadata_policy = rp_policy(serde_json::json!({(claim): {"one_of": ["a"]}}));
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_one_of_on_scope_even_for_a_matching_string() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({"scope":{"one_of":["openid email","phone"]}}));
    let assert_invalid = |chain| {
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    };
    assert_invalid(chain.clone());
    chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap()
        .scope = Some("openid email".into());
    assert_invalid(chain.clone());
    chain[1].metadata_policy = rp_policy(json!({"scope":{"value":"openid email"}}));
    assert_invalid(chain);
}

#[test]
fn signed_policy_superset_unions_requirements_for_present_parameters() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({
        "scope":{"superset_of":["openid"]},
        "grant_types":{"superset_of":["authorization_code"]}
    }));
    validate_policy_chain(chain.clone()).unwrap();
    chain[1].metadata_policy = rp_policy(json!({"grant_types":{"superset_of":["refresh_token"]}}));
    for grants in [["authorization_code"], ["refresh_token"]] {
        chain[1].metadata = Some(
            serde_json::from_value(json!({"openid_relying_party":{"grant_types":grants}})).unwrap(),
        );
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_incompatible_resolved_operators() {
    use serde_json::json;
    for (upper, lower) in [
        (json!({"one_of":["a"]}), json!({"subset_of":["a"]})),
        (json!({"one_of":["a"]}), json!({"add":["a"]})),
        (json!({"one_of":["a"]}), json!({"superset_of":[]})),
        (json!({"one_of":["a"]}), json!({"value":"b"})),
        (json!({"add":["a"]}), json!({"value":null})),
        (json!({"add":["a"]}), json!({"value":"b"})),
        (json!({"add":["a"]}), json!({"subset_of":["b"]})),
        (json!({"superset_of":["a"]}), json!({"subset_of":["b"]})),
        (json!({"superset_of":["a"]}), json!({"value":"b"})),
    ] {
        let mut chain = full_chain();
        chain[2].metadata_policy = rp_policy(json!({"scope":upper}));
        chain[1].metadata_policy = rp_policy(json!({"scope":lower}));
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_overlays_subject_then_intersects_subsets_and_preserves_empty_arrays() {
    let mut chain = full_chain();
    chain[1].metadata = Some(
        serde_json::from_value(serde_json::json!({"openid_relying_party":{
            "scope":"openid email profile offline_access", "grant_types":[]
        }}))
        .unwrap(),
    );
    chain[2].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"subset_of":["openid","email","profile"]},
        "grant_types":{"default":["refresh_token"],"essential":true}
    }));
    chain[1].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"subset_of":["profile","openid","offline_access"]}
    }));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.scope.as_deref(), Some("openid profile"));
    assert_eq!(rp.redirect_uris.unwrap(), ["https://rp.example/callback"]);
    assert!(rp.grant_types.unwrap().is_empty());
}

#[test]
fn signed_policy_defaults_merge_only_when_equal_and_essential_is_checked_last() {
    let mut chain = full_chain();
    chain[3].metadata_policy = rp_policy(serde_json::json!({"scope":{"value":"ignored"}}));
    chain[1].metadata_policy = rp_policy(serde_json::json!({"scope":{"essential":false}}));
    assert!(
        validate_policy_chain(chain.clone())
            .unwrap()
            .scope
            .is_none()
    );
    chain[2].metadata_policy = rp_policy(serde_json::json!({"scope":{"essential":true}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "metadata_policy_essential_missing"
    );
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"scope":{"essential":true,"default":"openid"}}));
    chain[1].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"default":"openid"},"grant_types":{"subset_of":[],"essential":true}
    }));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.scope.as_deref(), Some("openid"));
    assert!(rp.grant_types.unwrap().is_empty());
}

#[test]
fn signed_policy_conflicting_defaults_are_rejected() {
    let mut chain = full_chain();
    chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap()
        .grant_types = None;
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["authorization_code"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["client_credentials"]}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["authorization_code"]}}));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.grant_types.unwrap(), ["authorization_code"]);
}

#[test]
fn signed_policy_value_must_be_within_subset_of() {
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(
        serde_json::json!({"grant_types":{"value":["authorization_code"],"subset_of":["client_credentials"]}}),
    );
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"value":["authorization_code"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"subset_of":["client_credentials"]}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"subset_of":["client_credentials"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"value":["authorization_code"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(
        serde_json::json!({"grant_types":{"value":["authorization_code"],"subset_of":["authorization_code","client_credentials"]}}),
    );
    let rp = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(rp.grant_types.unwrap(), ["authorization_code"]);
    let mut chain = full_chain();
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"scope":{"value":"openid email","subset_of":["openid"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
}

#[test]
fn signed_policy_rejects_invalid_shapes_types_and_null_essential_combination() {
    use serde_json::json;
    for policy in [
        Some(Value::Null),
        Some(json!([])),
        rp_policy(json!({"scope":false})),
        rp_policy(json!({"scope":{"essential":1}})),
        rp_policy(json!({"scope":{"add":"openid"}})),
        rp_policy(json!({"scope":{"one_of":true}})),
        rp_policy(json!({"scope":{"superset_of":null}})),
        rp_policy(json!({"grant_types":{"subset_of":"code"}})),
        rp_policy(json!({"scope":{"value":[]}})),
        rp_policy(json!({"grant_types":{"default":[1]}})),
        rp_policy(json!({"scope":{"value":null,"essential":true,"default":"openid"}})),
    ] {
        let mut chain = full_chain();
        chain[1].metadata_policy = policy;
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}
