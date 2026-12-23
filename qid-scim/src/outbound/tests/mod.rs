use super::*;
use async_trait::async_trait;
use qid_core::models::ScimUser;
use std::sync::Mutex;

#[derive(Debug)]
struct RecordingTransport {
    status: u16,
    sent: Mutex<Vec<OutboundScimHttpRequest>>,
}

impl RecordingTransport {
    fn new(status: u16) -> Self {
        Self {
            status,
            sent: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl OutboundScimTransport for RecordingTransport {
    async fn send(&self, request: OutboundScimHttpRequest) -> QidResult<OutboundScimHttpResponse> {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request);
        Ok(OutboundScimHttpResponse {
            status: self.status,
            body: Some(serde_json::json!({ "ok": true })),
        })
    }
}

fn local_user() -> ScimUser {
    ScimUser {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        external_id: Some("ext-1".to_string()),
        user_name: "alice@example.com".to_string(),
        name_json: serde_json::json!({ "formatted": "Alice Example" }),
        emails_json: serde_json::json!([
            { "value": "secondary@example.com" },
            { "value": "alice@example.com", "primary": true }
        ]),
        enterprise_json: serde_json::json!({
            "department": "Platform",
            "costCenter": "RND"
        }),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn remote_config() -> OutboundScimClientConfig {
    OutboundScimClientConfig {
        base_url: "https://scim.example/scim/v2".into(),
        bearer_token: None,
    }
}

struct ScriptedTransport {
    replies: Mutex<std::collections::VecDeque<OutboundScimHttpResponse>>,
    sent: Mutex<Vec<OutboundScimHttpRequest>>,
}
impl ScriptedTransport {
    fn new(bodies: Vec<serde_json::Value>) -> Self {
        Self {
            replies: Mutex::new(
                bodies
                    .into_iter()
                    .map(|body| OutboundScimHttpResponse {
                        status: 200,
                        body: Some(body),
                    })
                    .collect(),
            ),
            sent: Mutex::new(vec![]),
        }
    }
}
#[async_trait]
impl OutboundScimTransport for ScriptedTransport {
    async fn send(&self, request: OutboundScimHttpRequest) -> QidResult<OutboundScimHttpResponse> {
        self.sent.lock().unwrap().push(request);
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request"))
    }
}

mod executor;
mod lookup;
mod plan;
mod reconciliation;
