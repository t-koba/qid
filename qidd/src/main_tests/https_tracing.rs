#[cfg(feature = "otel-otlp")]
use super::*;

#[cfg(feature = "otel-otlp")]
#[tokio::test]
async fn https_tracing_uses_the_daemon_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut config = ObservabilityConfig::default();
    config.tracing.endpoint = Some("https://localhost:4317".into());
    let logging = qid_observability::init_logging(&config).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), logging.shutdown())
        .await
        .unwrap()
        .unwrap();
}
