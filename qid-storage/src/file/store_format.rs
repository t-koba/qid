use super::*;
use std::path::Path;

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

pub(super) fn parse_current_store(content: &str) -> QidResult<Store> {
    let root = parse_store_json(content)?;
    let serde_json::Value::Object(mut fields) = root else {
        return Err(QidError::Internal {
            message: "failed to parse store file: expected a versioned JSON object".into(),
        });
    };
    let Some(version_value) = fields.remove("format_version") else {
        return Err(QidError::Config {
            message: "file store is unversioned; convert it offline with qid-file-store-migrate before opening".into(),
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
    let mut store: Store =
        serde_json::from_value(store_value.clone()).map_err(|e| QidError::Internal {
            message: format!("failed to parse store file: {e}"),
        })?;
    if index_loaded_store(&mut store)? {
        return Err(QidError::Config {
            message: "file store requires key normalization or legacy DCR migration; convert it offline with qid-file-store-migrate before opening".into(),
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

fn deserialize_legacy_store(raw: serde_json::Value) -> QidResult<Store> {
    let mut ignored = false;
    let store: Store =
        serde_ignored::deserialize(raw, |_| ignored = true).map_err(|e| QidError::Internal {
            message: format!("failed to parse legacy store: {e}"),
        })?;
    if ignored {
        return Err(QidError::Internal {
            message: "legacy store contains unknown fields".into(),
        });
    }
    Ok(store)
}

fn write_new_store_file(path: &Path, bytes: &[u8]) -> QidResult<()> {
    use std::io::Write;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|e| QidError::Internal {
            message: format!("failed to create output directory: {e}"),
        })?;
    }
    let write_result = {
        let mut file =
            staging::create_private_store_file(path).map_err(|e| QidError::Internal {
                message: format!("failed to create output store file: {e}"),
            })?;
        file.write_all(bytes).and_then(|()| file.sync_all())
    };
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(path);
        return Err(QidError::Internal {
            message: format!("failed to write output store file: {error}"),
        });
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Convert an unversioned legacy file store into the current versioned format.
///
/// Reads `input` without modifying it and creates `output`, which must not
/// already exist. The converted document is validated and normalized with the
/// same structural rules used when opening a current store.
pub fn migrate_legacy_file_store(input: &Path, output: &Path) -> QidResult<()> {
    validate_store_path_not_in_stage_namespace(input)?;
    validate_store_path_not_in_stage_namespace(output)?;
    if input == output {
        return Err(QidError::Config {
            message: "input and output paths must be distinct".into(),
        });
    }
    match std::fs::symlink_metadata(output) {
        Ok(_) => {
            return Err(QidError::Config {
                message: "output store path already exists".into(),
            });
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(QidError::Internal {
                message: format!("failed to inspect output store path: {e}"),
            });
        }
    }
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        match std::fs::metadata(parent) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(QidError::Config {
                    message: "output store path parent is not a directory".into(),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!("failed to inspect output store path: {e}"),
                });
            }
        }
    }
    let input_metadata = std::fs::metadata(input).map_err(|e| QidError::Internal {
        message: format!("failed to inspect input store path: {e}"),
    })?;
    if !input_metadata.is_file() {
        return Err(QidError::Config {
            message: "input store path must be a regular file".into(),
        });
    }
    // Prevent a concurrent qidd writer from changing the source during
    // conversion; the CLI is an offline operation, not a live-store rewrite.
    let _source_lock = acquire_process_lock(input)?;
    let content = std::fs::read_to_string(input).map_err(|e| QidError::Internal {
        message: format!("failed to read legacy store file: {e}"),
    })?;
    let raw = parse_store_json(&content)?;
    let serde_json::Value::Object(raw_fields) = raw else {
        return Err(QidError::Config {
            message: "legacy store must be a JSON object".into(),
        });
    };
    if raw_fields.contains_key("format_version") || raw_fields.contains_key("store") {
        return Err(QidError::Config {
            message: "input must be an unversioned legacy store".into(),
        });
    }
    let raw_store = serde_json::Value::Object(raw_fields);
    let mut store = deserialize_legacy_store(raw_store)?;
    index_loaded_store(&mut store)?;
    let output_content = encode_store_document(&store)?;
    write_new_store_file(output, output_content.as_bytes())
}
