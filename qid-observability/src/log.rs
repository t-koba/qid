use qid_core::config::ObservabilityConfig;
use std::io::Write;
use std::time::Duration;
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

/// Owns the optional exporter until the daemon stops. Shut down while Tokio is alive.
pub struct LoggingGuard {
    #[cfg(feature = "otel-otlp")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
    log_writer: Option<NonBlockingWriter>,
}

impl LoggingGuard {
    /// Flush completed spans and shut down off the async runtime thread, including
    /// on a current-thread runtime. Export failures never expose collector details.
    /// Accepted diagnostic logs are then drained within [`LOG_DRAIN_TIMEOUT`];
    /// a stalled destination never traps exit.
    pub async fn shutdown(self) -> anyhow::Result<()> {
        #[cfg(feature = "otel-otlp")]
        let otlp_result = if let Some(provider) = self.provider {
            tokio::task::spawn_blocking(move || {
                let flushed = provider.force_flush();
                let stopped = provider.shutdown();
                flushed
                    .and(stopped)
                    .map_err(|_| anyhow::anyhow!("OTLP flush/shutdown failed"))
            })
            .await
            .map_err(|_| anyhow::anyhow!("OTLP shutdown task failed"))?
        } else {
            Ok(())
        };
        if let Some(writer) = self.log_writer {
            let _ = writer.flush(LOG_DRAIN_TIMEOUT).await;
        }
        #[cfg(feature = "otel-otlp")]
        return otlp_result;
        #[cfg(not(feature = "otel-otlp"))]
        Ok(())
    }
}

/// Install one subscriber for configured logs and optional OTLP spans. RUST_LOG
/// filters both; without a valid RUST_LOG, the default remains `info`.
/// Call on a Tokio runtime. For HTTPS, the host selects a process-wide rustls
/// crypto provider when multiple backends are enabled (as qidd does).
pub async fn init_logging(config: &ObservabilityConfig) -> anyhow::Result<LoggingGuard> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let writer = non_blocking_stdout();
    let (subscriber, mut guard) = build_subscriber(config, env_filter, writer.clone())?;
    if subscriber.try_init().is_err() {
        guard.shutdown().await?;
        anyhow::bail!("failed to install observability subscriber");
    }
    guard.log_writer = Some(writer);
    Ok(guard)
}

// Shared by the global initializer and scoped tests, so tests exercise exactly
// the subscriber composition the daemon installs, without global test conflicts.
fn build_subscriber(
    config: &ObservabilityConfig,
    env_filter: tracing_subscriber::EnvFilter,
    writer: impl for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
) -> anyhow::Result<(impl tracing::Subscriber + Send + Sync, LoggingGuard)> {
    config.tracing.validate()?;
    let format = if config.logs.json() {
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .json()
            .boxed()
    } else {
        tracing_subscriber::fmt::layer().with_writer(writer).boxed()
    };
    let subscriber = tracing_subscriber::registry().with(format).with(env_filter);
    #[cfg(feature = "otel-otlp")]
    {
        use opentelemetry::trace::TracerProvider;
        let provider = crate::otlp::build_provider(&config.tracing)?;
        let layer = provider.as_ref().map(|provider| {
            tracing_opentelemetry::layer()
                .with_tracer(provider.tracer("qidd"))
                .with_error_fields_to_exceptions(false)
                .with_error_records_to_exceptions(false)
                .with_filter(tracing_subscriber::filter::filter_fn(|meta| meta.is_span()))
        });
        Ok((
            subscriber.with(layer),
            LoggingGuard {
                provider,
                log_writer: None,
            },
        ))
    }
    #[cfg(not(feature = "otel-otlp"))]
    {
        if config.tracing.endpoint.is_some() {
            anyhow::bail!("observability.tracing.endpoint requires the otel-otlp build feature");
        }
        Ok((subscriber, LoggingGuard { log_writer: None }))
    }
}

/// Queue job for the detached log writer thread: an accepted log line, or a
/// drain barrier whose acknowledgement fires once all earlier lines have been
/// handed to the destination.
enum LogJob {
    Line(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Lossy non-blocking stdout writer for diagnostic logs.
///
/// Tracing (including shutdown-path events) must never block a worker on a
/// stalled stdout, nor trap process exit: `write` enqueues with `try_send` and
/// drops the event when the bounded queue is full, always returning success
/// immediately. A detached OS thread (`qid-log-writer`) drains the queue to the
/// destination, ignoring write/flush errors. Dropping the writer or exiting
/// abandons the thread. Accounting records do NOT use this path; they keep
/// their own bounded sink with per-record acknowledgement.
#[derive(Clone)]
struct NonBlockingWriter {
    tx: std::sync::mpsc::SyncSender<LogJob>,
}

impl NonBlockingWriter {
    /// Wait until all lines accepted before the call have been handed to the
    /// destination. Enqueues a barrier behind them, retrying while the bounded
    /// queue is full, then awaits the worker's acknowledgement. Returns
    /// whether the barrier completed before `timeout`; a gone worker reports
    /// `false` promptly. Never waits beyond `timeout`.
    async fn flush(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        let mut pending: Option<LogJob> = Some(LogJob::Flush(ack_tx));
        loop {
            let job = match pending.take() {
                Some(job) => job,
                None => break,
            };
            match self.tx.try_send(job) {
                Ok(()) => break,
                Err(std::sync::mpsc::TrySendError::Full(job)) => {
                    if tokio::time::Instant::now() >= deadline {
                        return false;
                    }
                    pending = Some(job);
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    tokio::time::sleep(std::cmp::min(remaining, Duration::from_millis(5))).await;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        matches!(tokio::time::timeout(remaining, ack_rx).await, Ok(Ok(())))
    }
}

/// Per-event guard returned by [`NonBlockingWriter`]: buffers one formatted
/// event, then hands it to the background thread without blocking.
struct NonBlockingWriterGuard {
    tx: std::sync::mpsc::SyncSender<LogJob>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for NonBlockingWriter {
    type Writer = NonBlockingWriterGuard;
    fn make_writer(&'a self) -> Self::Writer {
        NonBlockingWriterGuard {
            tx: self.tx.clone(),
        }
    }
}

impl Write for NonBlockingWriterGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = self.tx.try_send(LogJob::Line(buf.to_vec()));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Bounded capacity (events) for the diagnostic log queue; overflow is dropped.
const NON_BLOCKING_LOG_CAPACITY: usize = 1024;

/// Intrinsic shutdown bound for draining accepted diagnostic logs.
///
/// Same spirit as the qidd runtime teardown bound: on expiry shutdown
/// proceeds, so a stalled destination must not trap exit.
const LOG_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Stdout-backed lossy writer used by [`init_logging`].
fn non_blocking_stdout() -> NonBlockingWriter {
    non_blocking(std::io::stdout(), NON_BLOCKING_LOG_CAPACITY)
}

/// Testable constructor: detached `qid-log-writer` thread drains `rx` into
/// `writer`, ignoring errors. `capacity` bounds pending events; `try_send`
/// drops when full so producers never block.
fn non_blocking(writer: impl Write + Send + 'static, capacity: usize) -> NonBlockingWriter {
    let (tx, rx) = std::sync::mpsc::sync_channel::<LogJob>(capacity);
    let _ = std::thread::Builder::new()
        .name("qid-log-writer".to_string())
        .spawn(move || {
            let mut writer = writer;
            while let Ok(job) = rx.recv() {
                match job {
                    LogJob::Line(event) => {
                        let _ = writer.write_all(&event);
                    }
                    LogJob::Flush(ack) => {
                        let _ = writer.flush();
                        let _ = ack.send(());
                    }
                }
            }
        });
    NonBlockingWriter { tx }
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;
