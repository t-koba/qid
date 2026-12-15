use qid_core::config::ObservabilityConfig;
use std::io::Write;
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

/// Owns the optional exporter until the daemon stops. Shut down while Tokio is alive.
pub struct LoggingGuard {
    #[cfg(feature = "otel-otlp")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl LoggingGuard {
    /// Flush completed spans and shut down off the async runtime thread, including
    /// on a current-thread runtime. Export failures never expose collector details.
    pub async fn shutdown(self) -> anyhow::Result<()> {
        #[cfg(feature = "otel-otlp")]
        if let Some(provider) = self.provider {
            return tokio::task::spawn_blocking(move || {
                let flushed = provider.force_flush();
                let stopped = provider.shutdown();
                flushed
                    .and(stopped)
                    .map_err(|_| anyhow::anyhow!("OTLP flush/shutdown failed"))
            })
            .await
            .map_err(|_| anyhow::anyhow!("OTLP shutdown task failed"))?;
        }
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
    let (subscriber, guard) = build_subscriber(config, env_filter, non_blocking_stdout())?;
    if subscriber.try_init().is_err() {
        guard.shutdown().await?;
        anyhow::bail!("failed to install observability subscriber");
    }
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
        Ok((subscriber.with(layer), LoggingGuard { provider }))
    }
    #[cfg(not(feature = "otel-otlp"))]
    {
        if config.tracing.endpoint.is_some() {
            anyhow::bail!("observability.tracing.endpoint requires the otel-otlp build feature");
        }
        Ok((subscriber, LoggingGuard {}))
    }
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
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
}

/// Per-event guard returned by [`NonBlockingWriter`]: buffers one formatted
/// event, then hands it to the background thread without blocking.
struct NonBlockingWriterGuard {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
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
        let _ = self.tx.try_send(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Bounded capacity (events) for the diagnostic log queue; overflow is dropped.
const NON_BLOCKING_LOG_CAPACITY: usize = 1024;

/// Stdout-backed lossy writer used by [`init_logging`].
fn non_blocking_stdout() -> NonBlockingWriter {
    non_blocking(std::io::stdout(), NON_BLOCKING_LOG_CAPACITY)
}

/// Testable constructor: detached `qid-log-writer` thread drains `rx` into
/// `writer`, ignoring errors. `capacity` bounds pending events; `try_send`
/// drops when full so producers never block.
fn non_blocking(writer: impl Write + Send + 'static, capacity: usize) -> NonBlockingWriter {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(capacity);
    let _ = std::thread::Builder::new()
        .name("qid-log-writer".to_string())
        .spawn(move || {
            let mut writer = writer;
            while let Ok(event) = rx.recv() {
                let _ = writer.write_all(&event).and_then(|()| writer.flush());
            }
        });
    NonBlockingWriter { tx }
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;
