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
