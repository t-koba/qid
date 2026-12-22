use super::runners::{
    run_directory_sync, run_key_rotation_execute, run_key_rotation_plan, run_notification_deliver,
    run_push_cleanup, run_retention_evaluate, run_retention_execute, run_scim_outbound_sync,
    run_siem_deliver, run_siem_redrive, run_worm_archive,
};
use super::support::{open_config, open_repo, open_repo_read_only, verify_worm_files};
use super::*;

pub(crate) async fn run(args: Args) -> anyhow::Result<serde_json::Value> {
    let command = match args.command {
        Command::WormVerify {
            manifest,
            signature,
            body,
            pinned_jwk,
        } => {
            return verify_worm_files(&manifest, &signature, &body, &pinned_jwk);
        }
        command => command,
    };
    let config = open_config(&args.config)?;
    let repo = open_command_repo(&config, &command).await?;
    dispatch_command(command, repo, &config).await
}

/// Opens the repository with the access mode the command needs.
async fn open_command_repo(
    config: &QidConfig,
    command: &Command,
) -> anyhow::Result<Arc<AnyRepository>> {
    // A directory-sync dry run must never invoke a mutating open: decide the
    // repository mode from the already-parsed command before touching storage.
    let dry_run_preview = matches!(command, Command::DirectorySync { dry_run: true, .. });
    if dry_run_preview {
        open_repo_read_only(config).await
    } else {
        open_repo(config).await
    }
}

async fn dispatch_command(
    command: Command,
    repo: Arc<AnyRepository>,
    config: &QidConfig,
) -> anyhow::Result<serde_json::Value> {
    match command {
        Command::WormVerify { .. } => unreachable!("offline command already handled"),
        Command::ScimOutboundSync {
            realm,
            endpoint,
            token_file,
            apply,
            orphan_action,
            page_size,
            max_resources,
            actor,
            reason,
        } => {
            run_scim_outbound_sync(
                repo.as_ref(),
                realm,
                endpoint,
                token_file,
                apply,
                orphan_action,
                page_size,
                max_resources,
                actor,
                reason,
            )
            .await
        }
        Command::PushCleanup { limit } => run_push_cleanup(repo.as_ref(), config, limit).await,
        Command::RetentionEvaluate {
            realm,
            actor,
            reason,
            now,
            record_audit_event,
        } => {
            run_retention_evaluate(repo.as_ref(), realm, actor, reason, now, record_audit_event)
                .await
        }
        Command::RetentionExecute {
            realm,
            archive_dir,
            actor,
            reason,
            now,
            archive_required,
            include_metadata_in_archive,
            record_audit_event,
            tsa_url,
            tsa_ca,
            tsa_timeout_seconds,
        } => {
            run_retention_execute(
                repo.as_ref(),
                config,
                realm,
                archive_dir,
                actor,
                reason,
                now,
                archive_required,
                include_metadata_in_archive,
                record_audit_event,
                tsa_url,
                tsa_ca,
                tsa_timeout_seconds,
            )
            .await
        }
        Command::WormArchive {
            realm,
            archive_dir,
            limit,
            actor,
            reason,
            now,
            include_metadata,
            record_audit_event,
            tsa_url,
            tsa_ca,
            tsa_timeout_seconds,
        } => {
            run_worm_archive(
                repo.as_ref(),
                config,
                realm,
                archive_dir,
                limit,
                actor,
                reason,
                now,
                include_metadata,
                record_audit_event,
                tsa_url,
                tsa_ca,
                tsa_timeout_seconds,
            )
            .await
        }
        Command::SiemDeliver {
            realm,
            endpoint_url,
            request_output,
            dry_run,
            timeout_seconds,
            limit,
            now,
            traceparent,
            audit_correlation_id,
            include_metadata,
            actor,
            reason,
            record_audit_event,
            completed_attempts,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_siem_deliver(
                repo.as_ref(),
                realm,
                endpoint_url,
                request_output,
                dry_run,
                timeout_seconds,
                limit,
                now,
                traceparent,
                audit_correlation_id,
                include_metadata,
                actor,
                reason,
                record_audit_event,
                completed_attempts,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::NotificationDeliver {
            realm,
            channel,
            provider,
            recipient,
            subject,
            body,
            template_id,
            data_json,
            request_output,
            dry_run,
            timeout_seconds,
            now,
            actor,
            reason,
            record_audit_event,
            completed_attempts,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_notification_deliver(
                repo.as_ref(),
                realm,
                channel,
                provider,
                recipient,
                subject,
                body,
                template_id,
                data_json,
                request_output,
                dry_run,
                timeout_seconds,
                now,
                actor,
                reason,
                record_audit_event,
                completed_attempts,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::SiemRedrive {
            id,
            request_output,
            dry_run,
            timeout_seconds,
            now,
            actor,
            reason,
            record_audit_event,
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        } => {
            run_siem_redrive(
                repo.as_ref(),
                id,
                request_output,
                dry_run,
                timeout_seconds,
                now,
                actor,
                reason,
                record_audit_event,
                max_attempts,
                base_delay_ms,
                max_delay_ms,
            )
            .await
        }
        Command::DirectorySync {
            realm,
            provider_id,
            actor,
            reason,
            now,
            record_audit_event,
            dry_run,
        } => {
            run_directory_sync(
                repo,
                config,
                realm,
                provider_id,
                actor,
                reason,
                now,
                record_audit_event,
                dry_run,
            )
            .await
        }
        Command::KeyRotationPlan {
            inventory,
            requirement,
            actor,
            reason,
            now,
            record_audit_event,
        } => {
            run_key_rotation_plan(
                repo.as_ref(),
                inventory,
                requirement,
                actor,
                reason,
                now,
                record_audit_event,
            )
            .await
        }
        Command::KeyRotationExecute {
            plan_json,
            output_dir,
            algorithm,
            passphrase_file,
            actor,
            reason,
            now,
            record_audit_event,
            force,
        } => {
            run_key_rotation_execute(
                repo.as_ref(),
                plan_json,
                output_dir,
                algorithm,
                passphrase_file,
                actor,
                reason,
                now,
                record_audit_event,
                force,
            )
            .await
        }
    }
}
