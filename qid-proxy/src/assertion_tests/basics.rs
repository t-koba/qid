use super::super::*;
use super::*;
/// Scoped store path for a file-repository fixture: dropping the returned

#[test]
fn test_jti_format() {
    let jti = generate_jti();
    assert!(
        jti.starts_with("qas_"),
        "JTI should start with 'qas_', got: {jti}"
    );
    assert!(jti.len() > 4, "JTI should have content after prefix");
}

#[test]
fn test_now_seconds_positive() {
    let now = qid_core::util::now_seconds();
    assert!(now > 1_700_000_000, "should be a reasonable unix timestamp");
}

#[test]
fn test_assertion_request_deserialize() {
    let json = r#"{"edge":"edge1"}"#;
    let req: AssertionRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.edge.as_deref(), Some("edge1"));
    assert!(req.session.is_none());
}
