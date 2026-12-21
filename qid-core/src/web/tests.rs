use super::parse_strict_json_value;

#[test]
fn exact_numbers_preserve_arbitrary_json_objects() {
    let number = "9007199254740992.000000000000000001";
    let nested = format!(r#"{{"values":[{number}]}}"#);
    let parsed = parse_strict_json_value(nested.as_bytes()).unwrap();
    assert_eq!(parsed["values"][0].as_number().unwrap().as_str(), number);

    let object =
        parse_strict_json_value(br#"{"value":{"$serde_json::private::Number":"1.0"}}"#).unwrap();
    assert_eq!(object["value"]["$serde_json::private::Number"], "1.0");
}

#[tokio::test]
async fn json_object_extractor_preserves_nested_objects_and_exact_numbers() {
    use super::JsonObject;
    use axum::{body::Body, extract::FromRequest, http::Request};

    let number = "9007199254740992.000000000000000001";
    let request = Request::builder()
        .header("content-type", "application/json")
        .body(Body::from(format!(
            r#"{{"values":[{{"$serde_json::private::Number":"1.0"}},{number}]}}"#
        )))
        .unwrap();
    let JsonObject(value) = JsonObject::<serde_json::Value>::from_request(request, &())
        .await
        .unwrap();
    assert_eq!(value["values"][0]["$serde_json::private::Number"], "1.0");
    assert_eq!(value["values"][1].as_number().unwrap().as_str(), number);
}

#[tokio::test]
async fn typed_value_fields_preserve_marker_shaped_objects() {
    use super::JsonObject;
    use axum::{body::Body, extract::FromRequest, http::Request};
    use std::collections::{BTreeMap, HashMap};

    #[derive(Debug, serde::Deserialize)]
    struct TypedProbe {
        #[serde(deserialize_with = "crate::web::deserialize_preserved_value")]
        raw: serde_json::Value,
        #[serde(
            default,
            deserialize_with = "crate::web::deserialize_preserved_string_map"
        )]
        context: HashMap<String, serde_json::Value>,
        #[serde(
            default,
            deserialize_with = "crate::web::deserialize_preserved_btree_map"
        )]
        profile: BTreeMap<String, serde_json::Value>,
        #[serde(
            default,
            deserialize_with = "crate::web::deserialize_optional_preserved_value"
        )]
        maybe: Option<serde_json::Value>,
        #[serde(default, deserialize_with = "crate::web::deserialize_preserved_value")]
        exact: serde_json::Value,
    }

    let exact = "9007199254740992.000000000000000001";
    let body = format!(
        r#"{{"raw":{{"$serde_json::private::Number":"1.0"}},"context":{{"k":{{"$serde_json::private::Number":"1.0"}}}},"profile":{{"p":{{"$serde_json::private::Number":"1.0"}}}},"maybe":{{"$serde_json::private::Number":"1.0"}},"exact":{exact}}}"#
    );
    let request = Request::builder()
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let JsonObject(probe) = JsonObject::<TypedProbe>::from_request(request, &())
        .await
        .expect("typed body with marker objects is accepted");
    for value in [
        &probe.raw,
        &probe.context["k"],
        &probe.profile["p"],
        probe.maybe.as_ref().expect("optional marker survives"),
    ] {
        assert!(
            value.is_object(),
            "marker-shaped object must survive as object, got {value}"
        );
        assert_eq!(value["$serde_json::private::Number"], "1.0");
    }
    assert_eq!(
        probe.exact.as_number().unwrap().as_str(),
        exact,
        "exact decimal literal must survive without normalization"
    );
}

#[test]
fn preserved_value_survives_marker_from_bytes_and_from_value() {
    use super::PreservedValue;

    let marker = br#"{"$serde_json::private::Number":"1.0"}"#;
    let from_bytes: PreservedValue =
        serde_json::from_slice(marker).expect("marker object from bytes");
    assert!(from_bytes.0.is_object());
    assert_eq!(from_bytes.0["$serde_json::private::Number"], "1.0");

    let strict = super::parse_strict_json_value(marker).unwrap();
    assert!(strict.is_object());
    let from_value: PreservedValue =
        serde_json::from_value(strict).expect("marker object from Value");
    assert!(from_value.0.is_object());
    assert_eq!(from_value.0["$serde_json::private::Number"], "1.0");

    let exact = b"9007199254740992.000000000000000001";
    let number: PreservedValue = serde_json::from_slice(exact).unwrap();
    assert_eq!(
        number.0.as_number().unwrap().as_str(),
        "9007199254740992.000000000000000001"
    );
}

#[tokio::test]
async fn typed_extractor_rejects_duplicates_and_array_roots() {
    use super::JsonObject;
    use axum::{body::Body, extract::FromRequest, http::Request};
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Probe {
        #[allow(dead_code)]
        email: String,
    }

    let duplicate = Request::builder()
        .header("content-type", "application/json")
        .body(Body::from(r#"{"email":"a","email":"b"}"#))
        .unwrap();
    let error = JsonObject::<Probe>::from_request(duplicate, &())
        .await
        .expect_err("duplicate member must be rejected");
    assert!(
        error.to_string().contains("duplicate JSON member name"),
        "unexpected error: {error}"
    );

    let array = Request::builder()
        .header("content-type", "application/json")
        .body(Body::from(r#"["chosen-id","a@example.com"]"#))
        .unwrap();
    let error = JsonObject::<Probe>::from_request(array, &())
        .await
        .expect_err("array root must be rejected");
    assert!(
        error.to_string().contains("must be a JSON object"),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_duplicate_root_member() {
    let error = parse_strict_json_value(br#"{"client_id":"one","client_id":"two"}"#)
        .expect_err("a duplicate root member is rejected");
    assert!(
        error
            .to_string()
            .contains("duplicate JSON member name: client_id"),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_escaped_duplicate_member_name() {
    let error = parse_strict_json_value(br#"{"sub":"x","\u0073ub":"y"}"#)
        .expect_err("an escaped spelling of the same member is a duplicate");
    assert!(
        error
            .to_string()
            .contains("duplicate JSON member name: sub"),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_duplicate_nested_member() {
    let error = parse_strict_json_value(br#"{"claims":{"acr":"one","acr":"two"}}"#)
        .expect_err("a duplicate nested member is rejected");
    assert!(
        error
            .to_string()
            .contains("duplicate JSON member name: acr"),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_duplicate_member_in_array_element() {
    let error = parse_strict_json_value(br#"{"items":[{"type":"one","type":"two"}]}"#)
        .expect_err("a duplicate member inside an array is rejected");
    assert!(
        error
            .to_string()
            .contains("duplicate JSON member name: type"),
        "unexpected error: {error}"
    );
}

#[test]
fn preserves_unique_members_independent_of_order() {
    let left = parse_strict_json_value(br#"{"a":1,"nested":{"x":true,"y":[1,"two",null]}}"#)
        .expect("unique members are accepted");
    let right = parse_strict_json_value(br#"{"nested":{"y":[1,"two",null],"x":true},"a":1}"#)
        .expect("unique members are accepted");
    assert_eq!(left, right);
    assert_eq!(left["a"], 1);
    assert_eq!(left["nested"]["x"], true);
    assert_eq!(left["nested"]["y"][1], "two");
    assert!(left["nested"]["y"][2].is_null());
}
