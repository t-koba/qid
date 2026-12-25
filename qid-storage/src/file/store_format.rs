use super::*;

pub(super) fn rekey_records<T: Clone>(
    records: &mut HashMap<String, T>,
    key: impl Fn(&T) -> String,
    bindings: &str,
) -> QidResult<bool> {
    let mut rekeyed = HashMap::with_capacity(records.len());
    let mut changed = false;
    for (old_key, record) in records.iter() {
        let new_key = key(record);
        changed |= *old_key != new_key;
        if rekeyed.insert(new_key, record.clone()).is_some() {
            return Err(QidError::Internal {
                message: format!("file store contains duplicate {bindings}"),
            });
        }
    }
    *records = rekeyed;
    Ok(changed)
}

const STORE_FORMAT_VERSION: u32 = 1;

fn parse_store_json(content: &str) -> QidResult<serde_json::Value> {
    qid_core::web::parse_strict_json_value(content.as_bytes()).map_err(|e| {
        let detail = e.to_string();
        let detail = if detail.starts_with("duplicate JSON member name") {
            "duplicate object key".to_owned()
        } else {
            detail
        };
        QidError::Internal {
            message: format!("failed to parse store file: {detail}"),
        }
    })
}

pub(super) fn encode_store_document(store: &Store) -> QidResult<String> {
    #[derive(Serialize)]
    struct StoreDocument<'a> {
        format_version: u32,
        store: &'a Store,
    }
    serde_json::to_string(&StoreDocument {
        format_version: STORE_FORMAT_VERSION,
        store,
    })
    .map_err(|e| QidError::Internal {
        message: format!("failed to serialize store: {e}"),
    })
}

#[cfg(test)]
pub(super) fn current_store_document(store: &Store) -> serde_json::Value {
    serde_json::json!({
        "format_version": STORE_FORMAT_VERSION,
        "store": serde_json::to_value(store).unwrap(),
    })
}

#[cfg(test)]
pub(super) fn decode_current_store_bytes(bytes: &[u8]) -> Store {
    let document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        document.get("format_version"),
        Some(&serde_json::json!(STORE_FORMAT_VERSION))
    );
    serde_json::from_value(document["store"].clone()).unwrap()
}

fn parse_current_store_value(content: &str) -> QidResult<serde_json::Value> {
    let root = parse_store_json(content)?;
    let serde_json::Value::Object(mut fields) = root else {
        return Err(QidError::Internal {
            message: "failed to parse store file: expected a versioned JSON object".into(),
        });
    };
    let Some(version_value) = fields.remove("format_version") else {
        return Err(QidError::Config {
            message: "file store is unversioned; only the current versioned format is supported"
                .into(),
        });
    };
    let version = version_value.as_u64().ok_or_else(|| QidError::Config {
        message: "file store has an invalid format_version".into(),
    })?;
    if version != STORE_FORMAT_VERSION as u64 {
        return Err(QidError::Config {
            message: format!(
                "unsupported file store format_version {version}; expected {STORE_FORMAT_VERSION}"
            ),
        });
    }
    let Some(store_value) = fields.remove("store") else {
        return Err(QidError::Internal {
            message: "failed to parse store file: missing store document".into(),
        });
    };
    if !fields.is_empty() {
        return Err(QidError::Internal {
            message: "failed to parse store file: unknown top-level field".into(),
        });
    }
    Ok(store_value)
}

fn deserialize_current_store(store_value: &serde_json::Value) -> QidResult<Store> {
    serde_json::from_value(store_value.clone()).map_err(|e| QidError::Internal {
        message: format!("failed to parse store file: {e}"),
    })
}

pub(super) fn parse_current_store(content: &str) -> QidResult<Store> {
    let store_value = parse_current_store_value(content)?;
    let mut store = deserialize_current_store(&store_value)?;
    if index_loaded_store(&mut store)? {
        return Err(QidError::Config {
            message:
                "file store contains unnormalized keys; only the current store format is supported"
                    .into(),
        });
    }
    let canonical = serde_json::to_value(&store).map_err(|e| QidError::Internal {
        message: format!("failed to serialize store: {e}"),
    })?;
    if canonical != store_value {
        return Err(QidError::Internal {
            message: "store file contains unknown fields or is not in canonical current format"
                .into(),
        });
    }
    Ok(store)
}

/// Retire only AAuth enrollments failing current validation, reject any other
/// difference from canonical current data, and validate the resulting document
/// with the same parser used at runtime.
pub(super) fn retire_invalid_aauth_enrollments(content: &str) -> QidResult<(String, u64)> {
    let mut store_value = parse_current_store_value(content)?;
    let mut store = deserialize_current_store(&store_value)?;
    let invalid_keys: Vec<String> = store
        .aauth_agent_enrollments
        .iter()
        .filter(|(_, enrollment)| enrollment.validate().is_err())
        .map(|(key, _)| key.clone())
        .collect();
    for key in &invalid_keys {
        store.aauth_agent_enrollments.remove(key);
    }
    let canonical = serde_json::to_value(&store).map_err(|e| QidError::Internal {
        message: format!("failed to serialize store: {e}"),
    })?;
    if let Some(enrollments) = store_value
        .get_mut("aauth_agent_enrollments")
        .and_then(serde_json::Value::as_object_mut)
    {
        for key in &invalid_keys {
            enrollments.remove(key);
        }
    }
    if canonical != store_value {
        return Err(QidError::Internal {
            message:
                "store file contains unknown fields, normalization, or noncanonical data outside retired AAuth enrollments"
                    .into(),
        });
    }
    let output = encode_store_document(&store)?;
    parse_current_store(&output)?;
    Ok((output, invalid_keys.len() as u64))
}
