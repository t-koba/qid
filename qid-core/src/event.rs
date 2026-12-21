//! Event bus for internal pub/sub.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

/// Categories of internal events.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A session was revoked (global or realm-scoped).
    SessionRevoked,
    /// A token family was revoked.
    TokenFamilyRevoked,
    /// A policy decision was recorded.
    PepDecision,
    /// A key rotation completed.
    KeyRotated,
    /// An audit event was appended.
    AuditAppended,
    /// A user was created, updated, or deleted.
    UserChanged,
    /// A client was created or deleted.
    ClientChanged,
    /// A realm configuration was updated.
    RealmConfigChanged,
    /// A SCIM provisioning event occurred.
    ScimProvisioned,
}

/// An event payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub kind: EventKind,
    pub realm_id: Option<String>,
    pub tenant_id: Option<String>,
    pub payload: serde_json::Value,
    pub timestamp: u64,
}

/// Internal event bus trait.
pub trait EventBus: Send + Sync {
    /// Publish an event to all subscribers.
    fn publish(&self, event: Event);
    /// Register a callback invoked for every event. Returns its subscription ID.
    fn subscribe<F: Fn(&Event) + Send + Sync + 'static>(&self, f: F) -> usize;
    /// Remove a subscription. On success, no callback for this ID is still running.
    fn unsubscribe(&self, id: usize) -> bool;
}

/// In-memory event bus backed by a subscriber list.
type SubscriberEntry = (usize, Box<dyn Fn(&Event) + Send + Sync>);

pub struct MemoryEventBus {
    subscribers: std::sync::Mutex<Vec<SubscriberEntry>>,
    next_id: std::sync::atomic::AtomicUsize,
}

impl MemoryEventBus {
    pub fn new() -> Self {
        Self {
            subscribers: std::sync::Mutex::new(Vec::new()),
            next_id: std::sync::atomic::AtomicUsize::new(1),
        }
    }
}

impl Default for MemoryEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus for MemoryEventBus {
    fn publish(&self, event: Event) {
        let subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        for (_, f) in subs.iter() {
            f(&event);
        }
    }

    fn subscribe<F: Fn(&Event) + Send + Sync + 'static>(&self, f: F) -> usize {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        subs.push((id, Box::new(f)));
        id
    }

    fn unsubscribe(&self, id: usize) -> bool {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let before = subs.len();
        subs.retain(|(subscriber_id, _)| *subscriber_id != id);
        subs.len() != before
    }
}

/// Global event bus instance for in-process pub/sub.
pub static GLOBAL_EVENT_BUS: LazyLock<MemoryEventBus> = LazyLock::new(MemoryEventBus::new);

/// One PEP policy decision, retained briefly for realm admin visibility.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PepDecisionRecord {
    pub decision_id: String,
    pub realm: String,
    pub decision: String,
    pub policy_id: Option<String>,
    pub policy_tags: Vec<String>,
    pub request_id: Option<String>,
    pub created_at: u64,
}

/// Bounded in-memory history partitioned by realm. Each realm retains at
/// most `cap` newest entries; eviction is O(1) and one realm's traffic can
/// never evict another realm's entries. Process-local: entries are lost on
/// restart and are not shared between processes.
pub struct RealmBoundedHistory<T> {
    cap_per_realm: usize,
    by_realm: HashMap<String, VecDeque<T>>,
}

impl<T> RealmBoundedHistory<T> {
    pub fn new(cap_per_realm: usize) -> Self {
        Self {
            cap_per_realm: cap_per_realm.max(1),
            by_realm: HashMap::new(),
        }
    }

    pub fn push(&mut self, realm_id: &str, item: T) {
        let entries = self.by_realm.entry(realm_id.to_string()).or_default();
        while entries.len() >= self.cap_per_realm {
            entries.pop_front();
        }
        entries.push_back(item);
    }
}

impl<T: Clone> RealmBoundedHistory<T> {
    /// Entries for one realm, oldest first.
    pub fn get(&self, realm_id: &str) -> Vec<T> {
        self.by_realm
            .get(realm_id)
            .map(|entries| entries.iter().cloned().collect())
            .unwrap_or_default()
    }
}

const PEP_DECISION_RECORD_LIMIT: usize = 1000;

static PEP_DECISIONS: LazyLock<std::sync::Mutex<RealmBoundedHistory<PepDecisionRecord>>> =
    LazyLock::new(|| std::sync::Mutex::new(RealmBoundedHistory::new(PEP_DECISION_RECORD_LIMIT)));

/// Record a PEP decision for later admin viewing. Called by the PEP
/// decision endpoint after a successful evaluation.
pub fn record_pep_decision(record: PepDecisionRecord) {
    let Ok(mut decisions) = PEP_DECISIONS.lock() else {
        return;
    };
    let realm_id = record.realm.clone();
    decisions.push(&realm_id, record);
}

/// Recorded PEP decisions for one realm, oldest first.
pub fn pep_decisions(realm_id: &str) -> Vec<PepDecisionRecord> {
    PEP_DECISIONS
        .lock()
        .map(|decisions| decisions.get(realm_id))
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "event/tests.rs"]
mod tests;
