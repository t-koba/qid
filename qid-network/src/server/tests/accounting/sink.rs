use super::access::TEST_SECRET;
use super::*;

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
