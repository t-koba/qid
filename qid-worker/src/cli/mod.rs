use anyhow::{Context, ensure};
use qid_core::{
    config::{QidConfig, push_retention_seconds},
    util::now_seconds,
};
use qid_ops::{
    KeyRotationPlan, parse_key_rotation_requirement, parse_keyring_inventory_record,
    read_key_passphrase,
};
use qid_storage::AnyRepository;
use qid_worker::{
    AuditEvidenceManifest, AuditRetentionExecutionConfig, AuditRetentionJobConfig,
    AuditSiemDeliveryConfig, AuditSiemRedriveConfig, AuditSiemRetryPolicy, AuditTimestampConfig,
    AuditWormArchiveConfig, AuditWormObject, AuditWormPutResult, DeliveryTransport,
    DirectorySyncJobConfig, KeyRotationExecutionJobConfig, KeyRotationPlanningJobConfig,
    NotificationChannel, NotificationDeliveryConfig, NotificationRetryPolicy, WormArchiveTransport,
    connect_audit_manifest_signer, parse_pinned_audit_jwk, run_audit_retention_execution_job,
    run_audit_retention_job, run_audit_siem_delivery_job, run_audit_siem_redrive_job,
    run_audit_worm_archive_job, run_directory_sync_job, run_key_rotation_execution_job,
    run_key_rotation_planning_job, run_notification_delivery_job, verify_audit_evidence_archive,
    verify_audit_manifest_signature,
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{
    cell::RefCell,
    fs::{self, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

mod args;
mod dispatch;
mod runners;
mod support;

pub(crate) use args::*;
pub(crate) use dispatch::*;

#[cfg(test)]
#[path = "../cli_tests/mod.rs"]
mod tests;
