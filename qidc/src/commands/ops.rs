use crate::*;

pub(crate) async fn run_ops(config_paths: Vec<PathBuf>, command: OpsCommand) -> anyhow::Result<()> {
    match command {
        OpsCommand::Check => run_ops_check(config_paths).await,
        OpsCommand::BackupManifest(backup_args) => {
            run_ops_backup_manifest(config_paths, backup_args).await
        }
        OpsCommand::RestorePlan(restore_args) => {
            run_ops_restore_plan(config_paths, restore_args).await
        }
        OpsCommand::RestoreExecute(restore_args) => {
            run_ops_restore_execute(config_paths, restore_args).await
        }
        OpsCommand::CacheKey(cache_args) => run_ops_cache_key(config_paths, cache_args).await,
        OpsCommand::KeyRotationPlan(rotation_args) => {
            run_ops_key_rotation_plan(rotation_args).await
        }
        OpsCommand::KeyRotationCheck => run_ops_key_rotation_check(config_paths).await,
        OpsCommand::SiemDlqList(dlq_args) => run_ops_siem_dlq_list(config_paths, dlq_args).await,
        OpsCommand::SiemDlqRedrive(redrive_args) => {
            run_ops_siem_dlq_redrive(config_paths, redrive_args).await
        }
    }
}

pub(crate) async fn run_ops_check(config_paths: Vec<PathBuf>) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let cache = cache_backend_config_from_qid(&config)?;
    cache.validate().context("ops cache validation failed")?;
    let checks = serde_json::json!({
        "cache": {
            "kind": cache.kind,
            "endpoints": cache.endpoints,
            "key_prefix": cache.key_prefix,
            "ttl_seconds": cache.ttl_seconds,
            "source": "storage.cache",
        },
        "cluster": {
            "cluster_id": config.ops.cluster.cluster_id,
            "region": config.ops.cluster.region,
            "node_id": config.ops.cluster.node_id,
            "leader_lease_ttl_seconds": config.ops.cluster.leader_lease_ttl_seconds,
            "multi_region_active_active": config.ops.cluster.multi_region_active_active,
        },
        "backup": {
            "enabled": config.ops.backup.enabled,
            "object_store_uri": config.ops.backup.object_store_uri,
            "migration_version": config.ops.backup.migration_version,
        },
        "emergency": {
            "read_only": config.ops.emergency.read_only,
        },
        "readiness": ops_readiness_descriptions(),
        "status": "ok",
    });
    println!("{}", serde_json::to_string_pretty(&checks)?);
    Ok(())
}

pub(crate) async fn run_ops_backup_manifest(
    config_paths: Vec<PathBuf>,
    backup_args: BackupManifestArgs,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let source_cluster_id = backup_args
        .source_cluster_id
        .or(config.ops.cluster.cluster_id)
        .context("source cluster id is required")?;
    let migration_version = backup_args
        .migration_version
        .or(config.ops.backup.migration_version)
        .context("migration version is required")?;
    let objects = backup_args
        .object
        .iter()
        .map(|raw| parse_backup_object(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let manifest = build_backup_manifest(
        &source_cluster_id,
        &migration_version,
        qid_core::util::now_seconds(),
        objects,
    )?;
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}

pub(crate) async fn run_ops_restore_plan(
    config_paths: Vec<PathBuf>,
    restore_args: RestorePlanArgs,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let manifest = read_backup_manifest(&restore_args.manifest)?;
    let current_migration_version = restore_args
        .current_migration_version
        .or(config.ops.backup.migration_version)
        .context("current migration version is required")?;
    let read_only = restore_args.read_only || config.ops.emergency.read_only;
    let plan = ops_plan_restore(
        &manifest,
        &restore_args.target_cluster_id,
        &current_migration_version,
        read_only,
    );
    let plan = serde_json::to_value(&plan)?;
    println!("{}", serde_json::to_string_pretty(&plan)?);
    if report_failed(&plan) {
        std::process::exit(1);
    }
    Ok(())
}

pub(crate) async fn run_ops_restore_execute(
    config_paths: Vec<PathBuf>,
    restore_args: RestoreExecuteArgs,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let manifest = read_backup_manifest(&restore_args.manifest)?;
    let current_migration_version = restore_args
        .current_migration_version
        .or(config.ops.backup.migration_version)
        .context("current migration version is required")?;
    let read_only = restore_args.read_only || config.ops.emergency.read_only;
    let mut store = LocalRestoreStore::new(restore_args.source_dir, restore_args.target_dir);
    let report = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: restore_args.target_cluster_id,
            current_migration_version,
            read_only_enabled: read_only,
            allow_overwrite: restore_args.allow_overwrite,
            dry_run: restore_args.dry_run,
        },
    )?;
    let report = serde_json::to_value(&report)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report_failed(&report) {
        std::process::exit(1);
    }
    Ok(())
}

pub(crate) async fn run_ops_cache_key(
    config_paths: Vec<PathBuf>,
    cache_args: CacheKeyArgs,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let cache_config = cache_backend_config_from_qid(&config)?;
    let cache_key = CacheKey::new(cache_args.namespace, cache_args.material)?;
    let rendered = cache_key.render(&cache_config)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "key": rendered,
            "digest": cache_key.digest,
        }))?
    );
    Ok(())
}

pub(crate) async fn run_ops_key_rotation_plan(
    rotation_args: KeyRotationPlanArgs,
) -> anyhow::Result<()> {
    let inventory = rotation_args
        .inventory
        .iter()
        .map(|raw| parse_keyring_inventory_record(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let requirements = rotation_args
        .requirement
        .iter()
        .map(|raw| parse_key_rotation_requirement(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let now = rotation_args
        .now
        .unwrap_or_else(qid_core::util::now_seconds);
    let plans = plan_key_rotation(&inventory, &requirements, now);
    println!("{}", serde_json::to_string_pretty(&plans)?);
    Ok(())
}

pub(crate) async fn run_ops_key_rotation_check(config_paths: Vec<PathBuf>) -> anyhow::Result<()> {
    let config = load_config(&config_paths)?;
    let state_dir = primary_config_path(&config_paths)?
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("qid-state");
    let now = qid_core::util::now_seconds();
    let mut all_plans = Vec::new();
    for keyring in &config.crypto.keyrings {
        let max_age_days = keyring.rotation.max_age_days;
        let overlap_days = keyring.rotation.overlap_days;
        let require_remote = matches!(keyring.signer.r#type.as_str(), "kms" | "remote");
        let require_dedicated = keyring.purposes.len() <= 1;
        for purpose in &keyring.purposes {
            let key_purpose = parse_key_purpose(purpose)?;
            let (private_path, _public_path) =
                if keyring.name == "default" && config.crypto.default_alg == "ES256" {
                    (
                        state_dir.join("signing-key.pem"),
                        state_dir.join("signing-key.pub.pem"),
                    )
                } else {
                    (
                        state_dir.join(format!("{}-private.pem", keyring.name)),
                        state_dir.join(format!("{}-public.pem", keyring.name)),
                    )
                };
            let created_at_epoch = if private_path.exists() {
                private_path
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| {
                        t.duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .map(|d| d.as_secs())
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            let inventory = vec![qid_ops::KeyringInventoryRecord {
                realm_id: keyring
                    .realm_id
                    .clone()
                    .unwrap_or_else(|| "default".to_string()),
                keyring_name: keyring.name.clone(),
                kid: keyring.name.clone(),
                purpose: key_purpose.clone(),
                signer_type: keyring.signer.r#type.clone(),
                created_at_epoch,
                not_before_epoch: created_at_epoch,
                retire_after_epoch: created_at_epoch + max_age_days * 86400,
                revoked: false,
            }];
            let requirements = vec![qid_ops::KeyRotationRequirement {
                realm_id: keyring
                    .realm_id
                    .clone()
                    .unwrap_or_else(|| "default".to_string()),
                purpose: key_purpose,
                max_age_days,
                overlap_days,
                require_remote_signer: require_remote,
                require_dedicated_keyring: require_dedicated,
            }];
            let plans = plan_key_rotation(&inventory, &requirements, now);
            all_plans.extend(plans);
        }
    }
    let needs_rotation = !all_plans.is_empty();
    println!("{}", serde_json::to_string_pretty(&all_plans)?);
    if needs_rotation {
        eprintln!("WARNING: key rotation overdue");
        std::process::exit(1);
    }
    Ok(())
}

pub(crate) async fn run_ops_siem_dlq_list(
    config_paths: Vec<PathBuf>,
    dlq_args: SiemDlqListArgs,
) -> anyhow::Result<()> {
    if dlq_args.limit == 0 {
        anyhow::bail!("limit must be greater than zero");
    }
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    let status = dlq_args
        .status
        .as_deref()
        .map(parse_siem_delivery_status)
        .transpose()?;
    let records = repo
        .list_siem_deliveries(dlq_args.realm.as_deref(), status, dlq_args.limit)
        .await?;
    let records = records
        .iter()
        .map(summarize_siem_delivery)
        .collect::<Vec<_>>();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "command": "siem_dlq_list",
            "count": records.len(),
            "deliveries": records,
        }))?
    );
    Ok(())
}

pub(crate) async fn run_ops_siem_dlq_redrive(
    config_paths: Vec<PathBuf>,
    redrive_args: SiemDlqRedriveArgs,
) -> anyhow::Result<()> {
    let config = load_config(&config_paths).context("failed to load config")?;
    let repo = open_repo(&config).await?;
    let now = redrive_args.now.unwrap_or_else(qid_core::util::now_seconds);
    let record = repo
        .get_siem_delivery(&redrive_args.id)
        .await?
        .with_context(|| format!("SIEM delivery {} not found", redrive_args.id))?;
    repo.mark_siem_delivery_status(
        &record.id,
        SiemDeliveryStatus::Pending,
        0,
        Some(now),
        None,
        now,
    )
    .await?;
    let updated = repo
        .get_siem_delivery(&record.id)
        .await?
        .context("redriven SIEM delivery not found")?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "command": "siem_dlq_redrive",
            "delivery": summarize_siem_delivery(&updated),
        }))?
    );
    Ok(())
}
