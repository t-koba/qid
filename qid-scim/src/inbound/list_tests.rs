use super::*;
use http_body_util::BodyExt;

#[tokio::test]
async fn response_omits_next_cursor_for_overflow_zero_count_and_past_end() {
    for (start, count, total) in [(usize::MAX - 1, 200, 200), (0, 0, 1), (10, 1, 5)] {
        let response = Pagination {
            start,
            count,
            secret: "test-secret".to_string(),
            scope: "scope".to_string(),
            requested_count: count,
        }
        .response(total, Vec::new());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("collect list response")
            .to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("parse list response");
        assert_eq!(body["startIndex"], serde_json::json!(start + 1));
        assert!(
            body.get("nextCursor").is_none(),
            "unexpected cursor for start={start}, count={count}, total={total}"
        );
    }
}

#[test]
fn cursor_scope_keeps_field_boundaries() {
    assert_ne!(
        cursor_scope_fingerprint("Users", "corp:", Some("externalId pr"), None),
        cursor_scope_fingerprint("Users", "corp", Some(":externalId pr"), None),
    );
    assert_ne!(
        cursor_scope_fingerprint("Users", "corp", None, None),
        cursor_scope_fingerprint("Users", "corp", Some(""), None),
    );
}

#[test]
fn cursor_rejects_offset_without_representable_start_index() {
    let secret = b"test-secret";
    let scope = cursor_scope_fingerprint("Users", "corp", None, None);
    let cursor = encode_cursor(secret, usize::MAX, 1, &scope).expect("encode cursor");
    assert!(decode_cursor(secret, &cursor, &scope).is_none());
}

#[tokio::test]
async fn over_cap_index_cursor_repeats_the_requested_count() {
    let requested = MAX_LIST_RESULTS + 1;
    let response = Pagination {
        start: 0,
        count: MAX_LIST_RESULTS,
        requested_count: requested,
        secret: "test-secret".to_string(),
        scope: "scope".to_string(),
    }
    .response(requested, Vec::new());
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect list response")
        .to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("parse list response");
    let cursor = body["nextCursor"]
        .as_str()
        .expect("over-cap index page must offer a continuation");
    let state = decode_cursor(b"test-secret", cursor, "scope").expect("decode cursor");
    assert_eq!(state.start, MAX_LIST_RESULTS);
    assert_eq!(state.count, requested);
}
