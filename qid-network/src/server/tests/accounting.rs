use super::access::{TEST_SECRET, signed_access_request};
use super::*;

#[tokio::test]
async fn accounting_response_builder_round_trips_with_request_authenticator() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let sink = CapturingSink::new();
    let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::AccountingResponse);
    assert_eq!(response.identifier, 7);
    assert!(response.attributes.is_empty());
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[tokio::test]
async fn accounting_response_builder_copies_proxy_state_in_order() {
    // Two Proxy-State attributes with distinct values (plus an
    // unrelated attribute between them): the response must carry
    // exactly the two Proxy-State values, in request order, and its
    // authenticator must verify with the shared secret.
    let request = signed_accounting_request(
        9,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy-state",
            },
            RadiusAttribute {
                kind: 40, // Acct-Status-Type
                value: &[1, 0, 0, 0],
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second!",
            },
        ],
    )
    .unwrap();
    let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
    let request_authenticator = request_packet.authenticator;
    let sink = CapturingSink::new();
    let response = build_radius_accounting_response(&request, TEST_SECRET, &sink)
        .await
        .unwrap();
    let (parsed, wire) = parse_radius_packet_with_wire(&response).unwrap();
    assert_eq!(parsed.code, RadiusCode::AccountingResponse);
    assert_eq!(parsed.identifier, 9);
    let proxy_values: Vec<&[u8]> = parsed
        .attributes
        .iter()
        .filter(|attr| attr.kind == attrs::PROXY_STATE)
        .map(|attr| attr.value)
        .collect();
    assert_eq!(
        proxy_values,
        vec![b"first-proxy-state".as_slice(), b"second!".as_slice()],
        "Proxy-State attributes copied unmodified and in order"
    );
    assert_eq!(
        parsed.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator),
        "response authenticator verifies with the shared secret"
    );
}

#[tokio::test]
async fn accounting_response_builder_rejects_invalid_requests() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let sink = CapturingSink::new();
    let error = build_radius_accounting_response(&request, b"wrong secret", &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::Unauthorized { message }
            if message == "RADIUS request authenticator mismatch"),
        "unexpected error: {error:?}"
    );
    let mut with_mac = signed_accounting_request(
        7,
        vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::MESSAGE_AUTHENTICATOR,
                value: &[0; 16],
            },
        ],
    )?;
    // Re-sign over the Message-Authenticator bytes; the builder rejects
    // its presence before the MD5 check.
    let authenticator = radius_authenticator(TEST_SECRET, &with_mac, &[0; 16]);
    with_mac[4..20].copy_from_slice(&authenticator);
    let error = build_radius_accounting_response(&with_mac, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "Message-Authenticator is not permitted in Accounting-Request"),
        "unexpected error: {error:?}"
    );
    let access = signed_access_request(None)?;
    let error = build_radius_accounting_response(&access, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "not an Accounting-Request packet"),
        "unexpected error: {error:?}"
    );
    Ok(())
}

#[test]
fn coa_response_builder_preserves_proxy_state_and_state_in_order() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::CoARequest,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first-proxy",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second-proxy",
            },
        ],
        false,
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let answer = build_radius_coa_response(&request, TEST_SECRET)?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::CoANAK);
    assert_eq!(response.identifier, 7);
    let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
    assert_eq!(
        kinds,
        vec![
            attrs::PROXY_STATE,
            attrs::STATE,
            attrs::PROXY_STATE,
            attrs::ERROR_CAUSE
        ]
    );
    assert_eq!(response.attributes[0].value, b"first-proxy");
    assert_eq!(response.attributes[1].value, b"opaque state");
    assert_eq!(response.attributes[2].value, b"second-proxy");
    assert_eq!(response.attributes[3].value, 406u32.to_be_bytes());
    assert!(
        response
            .attributes
            .iter()
            .all(|attr| attr.kind != attrs::USER_NAME),
        "User-Name must not be echoed"
    );
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[test]
fn disconnect_response_builder_drops_state() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::DisconnectRequest,
        vec![
            RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            },
            RadiusAttribute {
                kind: attrs::STATE,
                value: b"opaque state",
            },
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
        ],
        true,
    )?;
    let (request_packet, _) = parse_radius_packet_with_wire(&request)?;
    let request_authenticator = request_packet.authenticator;
    let answer = build_radius_coa_response(&request, TEST_SECRET)?;
    let (response, wire) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::DisconnectNAK);
    let kinds: Vec<u8> = response.attributes.iter().map(|attr| attr.kind).collect();
    assert_eq!(kinds, vec![attrs::PROXY_STATE, attrs::ERROR_CAUSE]);
    assert_eq!(response.attributes[0].value, b"proxy");
    assert_eq!(response.attributes[1].value, 406u32.to_be_bytes());
    assert_eq!(
        response.authenticator,
        radius_authenticator(TEST_SECRET, wire, &request_authenticator)
    );
    Ok(())
}

#[test]
fn coa_response_builder_rejects_invalid_requests() -> QidResult<()> {
    let request = signed_coa_request(
        RadiusCode::CoARequest,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
        false,
    )?;
    let mut tampered = request.clone();
    tampered[4] ^= 1;
    assert!(build_radius_coa_response(&tampered, TEST_SECRET).is_err());
    let error = build_radius_coa_response(&request, b"wrong secret").unwrap_err();
    assert!(
        matches!(&error, QidError::Unauthorized { .. }),
        "unexpected error: {error:?}"
    );
    let access = signed_access_request(None)?;
    let error = build_radius_coa_response(&access, TEST_SECRET).unwrap_err();
    assert!(
        matches!(&error, QidError::BadRequest { message }
            if message == "not a CoA/Disconnect-Request packet"),
        "unexpected error: {error:?}"
    );
    Ok(())
}

#[test]
fn radius_accounting_record_extracts_fields() {
    use crate::radius_attrs;
    let attributes = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_SESSION_ID,
            value: b"sess-123",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"first-proxy",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"second-proxy",
        },
        RadiusAttribute {
            kind: attrs::REPLY_MESSAGE,
            value: b"unrelated",
        },
        RadiusAttribute {
            kind: 46,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
    ];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
    assert_eq!(record.acct_session_id.as_deref(), Some("sess-123"));
    assert_eq!(record.proxy_state_count, 2);
    assert_eq!(record.attribute_count, 8);
    // Every request attribute survives verbatim, in wire order.
    assert_eq!(
        record.attributes,
        vec![
            (attrs::USER_NAME, b"alice".to_vec()),
            (radius_attrs::ACCT_STATUS_TYPE, vec![0, 0, 0, 2]),
            (radius_attrs::ACCT_SESSION_ID, b"sess-123".to_vec()),
            (attrs::PROXY_STATE, b"first-proxy".to_vec()),
            (attrs::PROXY_STATE, b"second-proxy".to_vec()),
            (attrs::REPLY_MESSAGE, b"unrelated".to_vec()),
            (46u8, vec![0, 0, 0, 90]),
            (radius_attrs::ACCT_INPUT_OCTETS, vec![0, 0, 16, 0]),
        ]
    );
    // Two Stop records differing only in usage values stay distinct.
    let mut varied = attributes.clone();
    varied[6] = RadiusAttribute {
        kind: 46,
        value: &[0, 0, 0, 91],
    };
    let varied_record = radius_accounting_record(&varied);
    assert_ne!(record, varied_record);
    // First occurrence wins for singular fields.
    let duplicates = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"bob",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 1],
        },
    ];
    let record = radius_accounting_record(&duplicates);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
}

#[test]
fn accounting_log_rendering_redacts_opaque_attributes() {
    let record = radius_accounting_record(&[
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_SESSION_TIME,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
        // Class (25) carrying a bearer-style token, a vendor-specific
        // attribute (26), and Proxy-State (33): opaque bytes must not
        // reach the rendered log form.
        RadiusAttribute {
            kind: 25,
            value: b"secret-token",
        },
        RadiusAttribute {
            kind: 26,
            value: b"vendor-bytes",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"proxysecret",
        },
        // High-order counters (RFC 2869): Input-Octets wraps at 4 GiB;
        // Gigawords carries the high 32 bits and is a plain numeric
        // accounting field, not opaque data.
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_GIGAWORDS,
            value: &[0, 0, 0, 1],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_OUTPUT_GIGAWORDS,
            value: &[0, 0, 0, 2],
        },
        // RFC 2868 tagged tunnels: Tunnel-Type tag 1 (L2TP) value 3;
        // Tunnel-Client-Endpoint tag 1 + address text.
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_TYPE,
            value: &[1, 0, 0, 3],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_CLIENT_ENDPOINT,
            value: b"\x01192.0.0.1",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_SERVER_ENDPOINT,
            value: b"192.0.0.2",
        },
    ]);
    let rendered = rendered_accounting_attributes(&record);
    let joined = format!("{rendered:?}");
    assert!(
        !joined.contains("secret"),
        "Class bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("vendor"),
        "VSA bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("proxysecret"),
        "Proxy-State bytes must be redacted: {joined}"
    );
    assert!(
        rendered.contains(&(46, "90".to_string())),
        "session time renders decimal: {rendered:?}"
    );
    assert!(
        rendered.contains(&(42, "4096".to_string())),
        "octet counter renders decimal: {rendered:?}"
    );
    assert!(rendered.contains(&(1, "alice".to_string())));
    assert!(rendered.contains(&(25, "<redacted 12 bytes>".to_string())));
    assert!(rendered.contains(&(33, "<redacted 11 bytes>".to_string())));
    assert!(
        rendered.contains(&(52, "1".to_string())),
        "input gigawords renders decimal, not redacted: {rendered:?}"
    );
    assert!(rendered.contains(&(53, "2".to_string())));
    assert!(
        rendered.contains(&(64, "tag=1:3".to_string())),
        "tagged Tunnel-Type renders tag and 3-byte value: {rendered:?}"
    );
    assert!(
        rendered.contains(&(66, "tag=1:192.0.0.1".to_string())),
        "tagged endpoint renders tag and address: {rendered:?}"
    );
    assert!(rendered.contains(&(67, "192.0.0.2".to_string())));
    // The record itself still retains the verbatim bytes in-process.
    assert_eq!(record.attributes[3].1, b"secret-token");
}

#[test]
fn radius_accounting_record_absent_fields_are_none() {
    use crate::radius_attrs;
    let attributes = vec![RadiusAttribute {
        kind: attrs::REPLY_MESSAGE,
        value: b"unrelated",
    }];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name, None);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.acct_session_id, None);
    assert_eq!(record.proxy_state_count, 0);
    assert_eq!(record.attribute_count, 1);
    // Truncated Acct-Status-Type carries no status value.
    let truncated = vec![RadiusAttribute {
        kind: radius_attrs::ACCT_STATUS_TYPE,
        value: &[0, 2],
    }];
    let record = radius_accounting_record(&truncated);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.attribute_count, 1);
}

#[tokio::test]
async fn accounting_sink_huge_capacity_constructs_without_preallocation() {
    // The queue grows only with enqueued jobs, so construction with
    // the largest representable capacity must not allocate for it.
    let sink = StdoutAccountingLineSink::spawned_with(
        std::io::empty(),
        usize::MAX,
        Duration::from_secs(5),
    );
    drop(sink);
}

#[tokio::test]
async fn accounting_sink_receives_record_before_response() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![
            RadiusAttribute {
                kind: attrs::USER_NAME,
                value: b"alice",
            },
            RadiusAttribute {
                kind: crate::radius_attrs::ACCT_SESSION_ID,
                value: b"sess-1",
            },
        ],
    )?;
    let sink = CapturingSink::new();
    let answer = build_radius_accounting_response(&request, TEST_SECRET, &sink).await?;
    let records = sink.records.lock().unwrap();
    assert_eq!(records.len(), 1);
    let value: serde_json::Value =
        serde_json::from_str(&records[0]).unwrap_or_else(|e| panic!("invalid JSON: {e}"));
    assert_eq!(value["user_name"], "alice");
    assert_eq!(value["acct_session_id"], "sess-1");
    let (response, _) = parse_radius_packet_with_wire(&answer)?;
    assert_eq!(response.code, RadiusCode::AccountingResponse);
    Ok(())
}

#[tokio::test]
async fn accounting_sink_failure_withholds_response() -> QidResult<()> {
    let request = signed_accounting_request(
        7,
        vec![RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        }],
    )?;
    let sink = FailingSink;
    let error = build_radius_accounting_response(&request, TEST_SECRET, &sink)
        .await
        .unwrap_err();
    assert!(matches!(error, QidError::Internal { .. }));
    Ok(())
}

#[tokio::test]
async fn blocked_writer_times_out_and_rejects_overflow() {
    use std::sync::Condvar;
    struct GatedWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Option<oneshot::Sender<()>>,
    }
    impl Write for GatedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            let (lock, signal) = &*self.gate;
            let open = lock.lock().unwrap_or_else(|e| e.into_inner());
            // Bound cleanup even if the executor stalls or an assertion fails.
            let (open, _) = signal
                .wait_timeout_while(open, Duration::from_secs(1), |open| !*open)
                .unwrap_or_else(|e| e.into_inner());
            if !*open {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered, started) = oneshot::channel();
    let writer = GatedWriter {
        gate: gate.clone(),
        entered: Some(entered),
    };
    let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
        writer,
        1,
        Duration::from_millis(100),
    ));
    let first = sink.clone();
    let blocked = tokio::spawn(async move { first.record("A".into()).await });
    assert!(started.await.is_ok());
    let mut queued = sink.record("B".into());
    tokio::select! {
        biased;
        result = &mut queued => panic!("queued record completed early: {result:?}"),
        () = std::future::ready(()) => {}
    }
    let overflow = tokio::time::timeout(Duration::from_millis(50), sink.record("C".into())).await;
    assert!(
        matches!(overflow, Ok(Err(QidError::Internal { message })) if message == "accounting sink queue full")
    );
    assert!(
        matches!(blocked.await, Ok(Err(QidError::Internal { message })) if message == "accounting sink timed out")
    );
    assert!(
        matches!(queued.await, Err(QidError::Internal { message }) if message == "accounting sink timed out")
    );
    *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    gate.1.notify_all();
    drop(sink);
}

#[test]
fn stalled_accounting_writer_does_not_trap_runtime_shutdown() {
    use std::sync::Condvar;
    use std::time::Instant;
    struct StalledWriter {
        gate: Arc<(Mutex<bool>, Condvar)>,
        entered: Option<oneshot::Sender<()>>,
    }
    impl Write for StalledWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            let (lock, signal) = &*self.gate;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            // Block until the test opens the gate; bounded so a failed
            // test cannot leak this thread forever.
            let (open, _spent) = signal
                .wait_timeout_while(guard, Duration::from_secs(5), |open| !*open)
                .unwrap_or_else(|e| e.into_inner());
            if !*open {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => panic!("test runtime build failed: {error}"),
    };
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered_tx, entered_rx) = oneshot::channel();
    let writer = StalledWriter {
        gate: gate.clone(),
        entered: Some(entered_tx),
    };
    let sink = Arc::new(StdoutAccountingLineSink::spawned_with(
        writer,
        1,
        Duration::from_millis(100),
    ));
    runtime.block_on(async {
        let task_sink = sink.clone();
        let pending =
            tokio::spawn(async move { task_sink.record("stalled".to_string()).await });
        let entered = tokio::time::timeout(Duration::from_secs(2), entered_rx).await;
        assert!(
            matches!(entered, Ok(Ok(()))),
            "writer thread did not block in write"
        );
        let outcome = pending.await;
        assert!(
            matches!(outcome, Ok(Err(QidError::Internal { ref message })) if message == "accounting sink timed out"),
            "record did not time out while the writer was stalled: {outcome:?}"
        );
    });
    // Dropping the runtime must not wait for the stalled writer thread,
    // which lives outside the runtime. The gate stays closed here.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let shutdown_gate = gate.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        drop(runtime);
        drop(sink);
        drop(shutdown_gate);
        let _ = done_tx.send(started.elapsed());
    });
    let shutdown = done_rx.recv_timeout(Duration::from_secs(2));
    assert!(
        shutdown.is_ok(),
        "runtime shutdown trapped by stalled stdout writer"
    );
    *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    gate.1.notify_all();
}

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

pub(super) fn signed_accounting_request(
    identifier: u8,
    attributes: Vec<RadiusAttribute<'_>>,
) -> QidResult<Vec<u8>> {
    let mut wire = encode_radius_packet(&RadiusPacket {
        code: RadiusCode::AccountingRequest,
        identifier,
        authenticator: [0; 16],
        attributes,
    });
    let authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&authenticator);
    Ok(wire)
}

pub(super) fn signed_coa_request(
    code: RadiusCode,
    mut attributes: Vec<RadiusAttribute<'_>>,
    include_message_authenticator: bool,
) -> QidResult<Vec<u8>> {
    if include_message_authenticator {
        attributes.push(RadiusAttribute {
            kind: attrs::MESSAGE_AUTHENTICATOR,
            value: &[0; 16],
        });
    }
    let mut wire = encode_radius_packet(&RadiusPacket {
        code,
        identifier: 7,
        authenticator: [0; 16],
        attributes,
    });
    if include_message_authenticator {
        let offset = wire.len() - 16;
        let message_authenticator =
            radius_message_authenticator(TEST_SECRET, &wire, &[0; 16], offset)?;
        wire[offset..].copy_from_slice(&message_authenticator);
    }
    let request_authenticator = radius_authenticator(TEST_SECRET, &wire, &[0; 16]);
    wire[4..20].copy_from_slice(&request_authenticator);
    Ok(wire)
}
