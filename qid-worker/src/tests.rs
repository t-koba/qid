use super::*;
use qid_core::models::{AuditEvent, AuditRetentionConfig};
use qid_crypto::{KeyProtector, PassphraseProtector, parse_encrypted_key};
use qid_ops::{
    KeyPurpose, KeyRotationAction, KeyRotationActionKind, KeyRotationPlan, KeyRotationPlanStatus,
    KeyRotationRequirement, KeyringInventoryRecord,
};
use qid_storage::{
    AuditRepository, FileRepository, SiemDeliveryRepository, SiemDeliveryStatus, SqlRepository,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
#[path = "tests/delivery_test.rs"]
mod delivery_test;
use std::sync::Mutex;

pub(crate) async fn seed_audit_event(repo: &SqlRepository, id: &str, created_at: u64) {
    repo.append_audit_event(&AuditEvent {
        id: id.to_string(),
        realm_id: Some("corp".to_string()),
        actor: "admin@example.com".to_string(),
        action: "audit.test".to_string(),
        target_type: "audit".to_string(),
        target_id: id.to_string(),
        reason: "test".to_string(),
        metadata_json: serde_json::json!({}),
        created_at,
        previous_hash: None,
        event_hash: None,
    })
    .await
    .unwrap();
}

struct CapturingTransport {
    response: AuditSiemHttpResponse,
    requests: Mutex<Vec<AuditSiemHttpRequest>>,
}

impl CapturingTransport {
    fn new(status: u16) -> Self {
        Self {
            response: AuditSiemHttpResponse { status, sent: true },
            requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl SiemWebhookTransport for CapturingTransport {
    async fn send(&self, request: AuditSiemHttpRequest) -> Result<AuditSiemHttpResponse, String> {
        self.requests.lock().unwrap().push(request);
        Ok(self.response.clone())
    }
}

struct InMemoryNotificationTransport {
    response: Result<NotificationResponse, String>,
    requests: Mutex<Vec<NotificationRequest>>,
}

impl InMemoryNotificationTransport {
    fn new(status: u16) -> Self {
        Self {
            response: Ok(NotificationResponse {
                status,
                provider_message_id: Some("msg-1".to_string()),
                sent: true,
            }),
            requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl NotificationTransport for InMemoryNotificationTransport {
    async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
        self.requests.lock().unwrap().push(request);
        self.response.clone()
    }
}

#[derive(Default)]
pub(super) struct InMemoryWormArchive {
    pub(super) objects: RefCell<BTreeMap<String, AuditWormObject>>,
    pub(super) reject_signature: bool,
}

impl WormArchiveTransport for InMemoryWormArchive {
    fn put_once(&self, object: AuditWormObject) -> Result<AuditWormPutResult, String> {
        if self.reject_signature && object.key.ends_with(".jws") {
            return Err("signature sidecar write failed".to_string());
        }
        let mut objects = self.objects.borrow_mut();
        if objects.contains_key(&object.key) {
            return Err(format!("object already exists: {}", object.key));
        }
        let key = object.key.clone();
        objects.insert(key.clone(), object);
        Ok(AuditWormPutResult {
            key: key.clone(),
            version_id: Some("v1".to_string()),
            location: format!("memory://{key}"),
        })
    }
}
mod key_rotation;
mod notification;
mod retention;
mod siem_delivery;
mod worm_archive;
