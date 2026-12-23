use super::*;

#[test]
fn condition_rejects_non_text_if_match_instead_of_dropping_it() {
    use crate::inbound::write::Condition;
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};
    let mut headers = HeaderMap::new();
    assert!(
        Condition::from_headers("corp".into(), &headers, USER_LOCATION)
            .unwrap()
            .is_none()
    );
    headers.insert(IF_MATCH, HeaderValue::from_bytes(b"\xff").unwrap());
    assert!(matches!(
        Condition::from_headers("corp".into(), &headers, USER_LOCATION),
        Err(WriteError::PreconditionFailed)
    ));
}
#[test]
fn split_if_match_field_lines_keep_every_candidate() {
    use crate::inbound::write::Condition;
    use axum::http::{HeaderMap, HeaderValue, header::IF_MATCH};

    let user = ScimUser {
        id: "user".into(),
        realm_id: "corp".into(),
        external_id: None,
        user_name: "alice".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    let version = crate::response::scim_user_version(&user, None, USER_LOCATION);

    let mut headers = HeaderMap::new();
    headers.append(IF_MATCH, HeaderValue::from_static("\"stale\""));
    headers.append(IF_MATCH, HeaderValue::from_str(&version).unwrap());
    assert!(crate::response::check_if_match(&headers, &version).is_ok());
    let condition = Condition::from_headers("corp".into(), &headers, USER_LOCATION)
        .unwrap()
        .unwrap();
    assert!(
        condition.matches_user(&user, |location| crate::response::scim_user_version(
            &user, None, location
        ))
    );

    let mut stale = HeaderMap::new();
    stale.append(IF_MATCH, HeaderValue::from_static("\"one\""));
    stale.append(IF_MATCH, HeaderValue::from_static("\"two\""));
    assert!(crate::response::check_if_match(&stale, &version).is_err());
    let condition = Condition::from_headers("corp".into(), &stale, USER_LOCATION)
        .unwrap()
        .unwrap();
    assert!(
        !condition.matches_user(&user, |location| crate::response::scim_user_version(
            &user, None, location
        ))
    );

    let mut bad = HeaderMap::new();
    bad.append(IF_MATCH, HeaderValue::from_str(&version).unwrap());
    bad.append(IF_MATCH, HeaderValue::from_bytes(b"\xff").unwrap());
    assert_eq!(
        crate::response::check_if_match(&bad, &version),
        Err("invalid If-Match header")
    );
    assert!(matches!(
        Condition::from_headers("corp".into(), &bad, USER_LOCATION),
        Err(WriteError::PreconditionFailed)
    ));
}
