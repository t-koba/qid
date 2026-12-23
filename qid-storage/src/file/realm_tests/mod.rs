use super::persistence_tests::{
    TestFile, assert_pending, complete, fail_next_flush, pause_after_rename, pause_next_write,
};

use super::*;

use serde_json::Value;

const RETAINED: &[&str] = &[
    "audit_events",
    "audit_retention_configs",
    "siem_deliveries",
    "marketplace_connectors",
    "relationship_tuples",
];

fn fixture(realm: &str) -> Value {
    fn replace_values(value: &mut Value, realm: &str) {
        match value {
            Value::String(text) => *text = text.replace("realm", realm),
            Value::Object(fields) => {
                for value in fields.values_mut() {
                    replace_values(value, realm);
                }
            }
            Value::Array(values) => {
                for value in values {
                    replace_values(value, realm);
                }
            }
            _ => {}
        }
    }
    let mut fixture: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/realm_store.json")).unwrap();
    for records in fixture.as_object_mut().unwrap().values_mut() {
        if let Value::Object(entries) = records {
            *entries = std::mem::take(entries)
                .into_iter()
                .map(|(key, mut value)| {
                    replace_values(&mut value, realm);
                    (key.replace("realm", realm), value)
                })
                .collect();
        } else {
            replace_values(records, realm);
        }
    }
    fixture
}

fn merge(store: &mut Value, fixture: Value, only_retained: bool) {
    for (field, value) in fixture.as_object().unwrap() {
        if only_retained && !RETAINED.contains(&field.as_str()) {
            continue;
        }
        match value {
            Value::Object(entries) => store[field]
                .as_object_mut()
                .unwrap()
                .extend(entries.clone()),
            Value::Array(entries) => store[field].as_array_mut().unwrap().extend(entries.clone()),
            _ => panic!("unexpected fixture field {field}"),
        }
    }
}

fn seeded_store(deleted: bool) -> Store {
    let mut value = serde_json::to_value(Store::default()).unwrap();
    merge(&mut value, fixture("realm-peer"), false);
    merge(&mut value, fixture("realm"), deleted);
    let mut store: Store = serde_json::from_value(value).unwrap();
    rekey_records(
        &mut store.ciam_profiles,
        |p| scoped_record_key(&p.realm_id, &p.user_id),
        "CIAM progressive profile owners",
    )
    .unwrap();
    rekey_records(
        &mut store.audit_retention_configs,
        |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
        "audit retention streams",
    )
    .unwrap();
    rekey_records(
        &mut store.iga_entitlements,
        |e| scoped_record_key(&e.tenant_id, &e.id),
        "IGA entitlement owners",
    )
    .unwrap();
    rekey_records(
        &mut store.iga_access_packages,
        |p| scoped_record_key(&p.tenant_id, &p.id),
        "IGA access package owners",
    )
    .unwrap();
    // Non-user tokens outside the deleted realm have no user ownership link.
    for subject in ["service", "workload"] {
        let mut token = store.access_tokens["realm-peer-record"].clone();
        token.jti = subject.into();
        token.user_id = subject.into();
        token.family_id = None;
        store.access_tokens.insert(subject.into(), token);
    }
    if !deleted {
        // Cross-realm direct owners do not make a deleted session's children
        // independent. Exercise both session and family links and user subjects.
        let mut family = store.token_families["realm-peer-record"].clone();
        family.id = "linked-family".into();
        family.session_id = Some("realm-record".into());
        store.token_families.insert(family.id.clone(), family);
        let mut code = store.authorization_codes["realm-peer-record"].clone();
        code.code_hash = "linked-code".into();
        code.session_id = Some("realm-record".into());
        store
            .authorization_codes
            .insert(code.code_hash.clone(), code);
        for (id, subject, family, realm) in [
            (
                "linked-token",
                "service",
                Some("linked-family"),
                "realm-peer",
            ),
            ("user-token", "realm-user", None, "realm-peer"),
            ("realm-service-token", "service", None, "realm"),
        ] {
            let mut token = store.access_tokens["service"].clone();
            token.jti = id.into();
            token.user_id = subject.into();
            token.family_id = family.map(String::from);
            token.realm_id = realm.into();
            store.access_tokens.insert(id.into(), token);
        }
    }
    store
}

async fn snapshot(repo: &FileRepository) -> Value {
    serde_json::to_value(&*repo.store.read().await).unwrap()
}

mod cancellation;
mod ciam;
mod creation;
mod deletion;
mod legacy;
mod workload;
