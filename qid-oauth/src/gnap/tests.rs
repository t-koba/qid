use super::*;

#[test]
fn gnap_grant_request_round_trip() {
    let request = GnapGrantRequest {
        access_token: Some(GnapAccessTokenRequest {
            access: vec![GnapAccess {
                r#type: "api".to_string(),
                locations: vec!["https://rs.example.com".to_string()],
                actions: vec!["read".to_string(), "write".to_string()],
                dat: vec!["resource".to_string()],
                identifier: None,
            }],
            flags: vec!["bearer".to_string()],
            label: Some("token-1".to_string()),
        }),
        client: Some(GnapClient {
            key: Some(GnapClientKey {
                proof: "httpsig".to_string(),
                jwk: serde_json::json!({"kty": "EC"}),
            }),
            class_id: None,
        }),
        subject: None,
        user: None,
        interact: None,
        capabilities: vec!["user.identifier".to_string()],
    };
    let json = serde_json::to_string(&request).unwrap();
    let parsed = parse_gnap_grant_request(&json).unwrap();
    assert_eq!(parsed.client.unwrap().key.unwrap().proof, "httpsig");
}

#[test]
fn gnap_grant_response_serialize() {
    let response = GnapGrantResponse {
        access_token: Some(GnapAccessTokenResponse {
            value: "token-value".to_string(),
            label: None,
            manage: Some("https://as.example.com/manage".to_string()),
            access: vec![],
            flags: vec![],
            expires_in: 3600,
            key: None,
            bound: None,
        }),
        continue_r: None,
        subject: None,
        interact: None,
        instance_id: Some("instance-1".to_string()),
    };
    let json = serialize_gnap_grant_response(&response).unwrap();
    assert!(json.contains("access_token"));
    assert!(json.contains("instance_id"));
}

#[test]
fn gnap_subject_identifier_round_trip() {
    let sub = GnapSubjectIdentifier {
        format: "iss_sub".to_string(),
        id: "user-1".to_string(),
    };
    let json = serde_json::to_string(&sub).unwrap();
    let parsed: GnapSubjectIdentifier = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.format, "iss_sub");
}
