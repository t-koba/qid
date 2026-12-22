use super::*;

pub(crate) fn verify_worm_files(
    manifest_path: &Path,
    signature_path: &Path,
    body_path: &Path,
    pinned_jwk_path: &Path,
) -> anyhow::Result<serde_json::Value> {
    let read =
        |path: &Path| fs::read(path).with_context(|| format!("failed to read {}", path.display()));
    let manifest_bytes = read(manifest_path)?;
    let signature = read(signature_path)?;
    let pinned_jwk = parse_pinned_audit_jwk(&read(pinned_jwk_path)?)?;
    verify_audit_manifest_signature(
        &manifest_bytes,
        std::str::from_utf8(&signature)?,
        &pinned_jwk,
    )?;

    let manifest: AuditEvidenceManifest =
        serde_json::from_slice(&manifest_bytes).context("invalid audit manifest JSON")?;
    ensure!(
        manifest.schema_version == AuditEvidenceManifest::SCHEMA_VERSION,
        "unsupported audit evidence manifest version"
    );
    let report = verify_audit_evidence_archive(&manifest, &read(body_path)?);
    ensure!(
        report.valid,
        "audit evidence verification failed: {}",
        report.error.as_deref().unwrap_or("invalid archive")
    );
    Ok(serde_json::json!({"command": "audit_worm_verify", "report": report}))
}

pub(crate) fn push_retention_seconds<'a>(policies: impl Iterator<Item = &'a PushConfig>) -> u64 {
    const DEFAULT_FLOOR: u64 = 86_400;
    policies
        .map(|push| {
            push.issuance_window_seconds
                .max(push.retention_seconds.unwrap_or(DEFAULT_FLOOR))
        })
        .max()
        .unwrap_or(DEFAULT_FLOOR)
}

pub(crate) fn open_config(config_path: &Path) -> anyhow::Result<QidConfig> {
    QidConfig::from_file(config_path.to_str().context("invalid config path")?)
        .context("failed to load config")
}

pub(crate) fn load_timestamp_config(
    url: Option<String>,
    ca_paths: Vec<PathBuf>,
    timeout_seconds: u64,
) -> anyhow::Result<Option<AuditTimestampConfig>> {
    match (url.as_ref(), ca_paths.is_empty()) {
        (None, true) => return Ok(None),
        (None, false) => anyhow::bail!("--tsa-ca requires --tsa-url"),
        (Some(_), true) => anyhow::bail!("--tsa-url requires at least one --tsa-ca"),
        (Some(_), false) => {}
    }
    ensure!(
        timeout_seconds > 0,
        "--tsa-timeout-seconds must be greater than zero"
    );
    let url = url.context("--tsa-url is required")?;
    let parsed = reqwest::Url::parse(&url).context("--tsa-url is invalid")?;
    ensure!(
        parsed.scheme() == "https" && parsed.host_str().is_some(),
        "--tsa-url must be an absolute https:// URL"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "--tsa-url must not contain user information"
    );

    let mut trusted_roots_der = Vec::new();
    for path in ca_paths {
        let bytes = fs::read(&path)
            .with_context(|| format!("failed to read TSA CA bundle {}", path.display()))?;
        let certificates = CertificateDer::pem_slice_iter(&bytes)
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse TSA CA bundle {}", path.display()))?;
        ensure!(
            !certificates.is_empty(),
            "TSA CA bundle contains no certificates: {}",
            path.display()
        );
        trusted_roots_der.extend(
            certificates
                .into_iter()
                .map(|certificate| certificate.as_ref().to_vec()),
        );
    }
    Ok(Some(AuditTimestampConfig {
        url,
        trusted_roots_der,
        timeout_seconds,
    }))
}

pub(crate) async fn open_repo(config: &QidConfig) -> anyhow::Result<Arc<AnyRepository>> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    Ok(Arc::new(
        AnyRepository::connect(&storage_url)
            .await
            .context("failed to connect to storage")?,
    ))
}

pub(crate) async fn open_repo_read_only(config: &QidConfig) -> anyhow::Result<Arc<AnyRepository>> {
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    Ok(Arc::new(
        AnyRepository::connect_read_only(&storage_url)
            .await
            .context("failed to connect to storage")?,
    ))
}

pub(crate) async fn deliver_notification_via_smtp(
    repo: &AnyRepository,
    config: NotificationDeliveryConfig,
    timeout_seconds: u64,
) -> anyhow::Result<qid_worker::NotificationDeliveryReport> {
    #[cfg(feature = "smtp-transport")]
    {
        let transport =
            qid_worker::SmtpTransport::from_env(config.provider.as_str(), timeout_seconds)
                .map_err(anyhow::Error::msg)?;
        Ok(run_notification_delivery_job(repo, &transport, config).await?)
    }
    #[cfg(not(feature = "smtp-transport"))]
    {
        let _ = (repo, config, timeout_seconds);
        anyhow::bail!(
            "SMTP notification provider requires qid-worker built with --features smtp-transport"
        )
    }
}

pub(crate) fn parse_notification_channel(raw: &str) -> anyhow::Result<NotificationChannel> {
    match raw {
        "email" => Ok(NotificationChannel::Email),
        "push" => Ok(NotificationChannel::Push),
        "sms" => Ok(NotificationChannel::Sms),
        other => anyhow::bail!("unsupported notification channel: {other}"),
    }
}

pub(crate) fn read_key_rotation_plan(path: &Path) -> anyhow::Result<KeyRotationPlan> {
    let body = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read key rotation plan {}", path.display()))?;
    serde_json::from_str(&body)
        .with_context(|| format!("failed to parse key rotation plan {}", path.display()))
}

pub(crate) struct LocalWormArchive {
    root: PathBuf,
    written: RefCell<Vec<AuditWormPutResult>>,
}

impl LocalWormArchive {
    pub(crate) fn new(root: PathBuf) -> anyhow::Result<Self> {
        fs::create_dir_all(&root)
            .with_context(|| format!("failed to create archive dir {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(&root).with_context(|| {
                format!("failed to read archive dir metadata {}", root.display())
            })?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o700 {
                anyhow::bail!(
                    "archive directory {} has permissions {:#o}, expected 0o700 (owner-only)",
                    root.display(),
                    mode,
                );
            }
        }
        Ok(Self {
            root,
            written: RefCell::new(Vec::new()),
        })
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, String> {
        let path = Path::new(key);
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            return Err("archive object key must be relative and stay inside archive root".into());
        }
        Ok(self.root.join(path))
    }
}

impl WormArchiveTransport for LocalWormArchive {
    fn put_once(&self, object: AuditWormObject) -> Result<AuditWormPutResult, String> {
        let path = self.object_path(&object.key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        file.write_all(&object.body).map_err(|e| e.to_string())?;
        let result = AuditWormPutResult {
            key: object.key,
            version_id: None,
            location: format!("file://{}", path.display()),
        };
        self.written.borrow_mut().push(result.clone());
        Ok(result)
    }
}
