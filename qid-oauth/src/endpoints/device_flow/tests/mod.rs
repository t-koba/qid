use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware,
};
use http_body_util::BodyExt;
use qid_core::{models::User, test_helpers};
use qid_crypto::LocalSigner;
use qid_session::browser::SessionManager;
use qid_storage::FileRepository;
use tower::ServiceExt;

// Remove the file store and its lock even if an assertion fails.

struct TestDirectory(std::path::PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Parse the page's request literal and its fetch body expression, rather
// than constructing an unrelated approval payload in the endpoint test.

fn page_submission(html: &str) -> (String, String) {
    let script = html
        .split_once("<script>const request=")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let mut json = serde_json::Deserializer::from_str(script).into_iter::<serde_json::Value>();
    let request = json.next().unwrap().unwrap();
    let handler = &script[json.byte_offset()..];
    assert!(handler.starts_with(";const approve="));
    assert!(handler.contains(
        "fetch(request.path,{method:\"POST\",headers:{\"Content-Type\":\"application/json\"},body:JSON.stringify(request.body),credentials:\"same-origin\"})"
    ));
    (
        request["path"].as_str().unwrap().to_string(),
        serde_json::to_string(&request["body"]).unwrap(),
    )
}

async fn response_text(response: Response) -> String {
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

mod reuse;
mod timing;
mod verification;
