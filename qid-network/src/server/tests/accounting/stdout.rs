use super::*;

#[tokio::test]
async fn stdout_sink_writes_one_flushed_json_line() -> QidResult<()> {
    let record = radius_accounting_record(&[
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_SESSION_ID,
            value: b"sess-1",
        },
    ]);
    let shared = std::sync::Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = StdoutAccountingLineSink::spawned(VecWriter {
        shared: shared.clone(),
    });
    sink.record(record.line()).await?;
    let bytes = shared.lock().unwrap().clone();
    assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1);
    assert!(bytes.ends_with(b"\n"));
    let value: serde_json::Value =
        serde_json::from_slice(&bytes[..bytes.len() - 1]).expect("valid JSON line");
    assert_eq!(value["user_name"], serde_json::json!("alice"));
    assert_eq!(value["acct_session_id"], serde_json::json!("sess-1"));
    assert_eq!(value["proxy_state_count"], serde_json::json!(0));
    assert_eq!(value["attribute_count"], serde_json::json!(2));
    assert!(value["attributes"].is_array());
    Ok(())
}

#[tokio::test]
async fn stdout_sink_write_failure_returns_internal() {
    let record = radius_accounting_record(&[RadiusAttribute {
        kind: attrs::USER_NAME,
        value: b"alice",
    }]);
    let sink = StdoutAccountingLineSink::spawned(FailingWriter);
    assert!(matches!(
        sink.record(record.line()).await,
        Err(QidError::Internal { .. })
    ));
}
