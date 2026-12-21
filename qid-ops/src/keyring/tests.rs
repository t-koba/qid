use super::*;

#[test]
fn rotation_paths_preserve_ascii_allowlist_and_default_empty_components() {
    let output_dir = Path::new("keys");
    for (input, safe) in [("", "default"), ("AZaz09-_", "AZaz09-_"), ("../é", "____")] {
        let base = format!("signing-key-{safe}-{safe}-{safe}");
        assert_eq!(
            rotation_key_paths(output_dir, input, input, input),
            (
                output_dir.join(format!("{base}.pem.enc")),
                output_dir.join(format!("{base}.pub.pem")),
                output_dir.join(format!("{base}.jwk.json")),
            )
        );
    }
}

fn key_record(
    keyring_name: &str,
    kid: &str,
    purpose: KeyPurpose,
    signer_type: &str,
    created_at_epoch: u64,
    not_before_epoch: u64,
    retire_after_epoch: u64,
) -> KeyringInventoryRecord {
    KeyringInventoryRecord {
        realm_id: "corp".to_string(),
        keyring_name: keyring_name.to_string(),
        kid: kid.to_string(),
        purpose,
        signer_type: signer_type.to_string(),
        created_at_epoch,
        not_before_epoch,
        retire_after_epoch,
        revoked: false,
    }
}

fn pep_rotation_requirement() -> KeyRotationRequirement {
    KeyRotationRequirement {
        realm_id: "corp".to_string(),
        purpose: KeyPurpose::PepAssertion,
        max_age_days: 90,
        overlap_days: 14,
        require_remote_signer: true,
        require_dedicated_keyring: true,
    }
}

#[test]
fn key_rotation_requires_pep_assertion_dedicated_remote_keyring() {
    let inventory = vec![
        key_record(
            "corp-shared",
            "shared-1",
            KeyPurpose::PepAssertion,
            "local",
            100,
            100,
            10_000,
        ),
        key_record(
            "corp-shared",
            "shared-2",
            KeyPurpose::OidcToken,
            "local",
            100,
            100,
            10_000,
        ),
    ];

    let plans = plan_key_rotation(&inventory, &[pep_rotation_requirement()], 1_000);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, KeyRotationPlanStatus::Rejected);
    assert!(
        plan.reasons
            .contains(&"dedicated_keyring_required:corp-shared".to_string())
    );
    assert!(
        plan.reasons
            .contains(&"remote_signer_required:corp-shared".to_string())
    );
}

#[test]
fn key_rotation_does_not_retire_key_without_retirement_epoch() {
    let active = key_record(
        "corp-pep-assertion",
        "pep-1",
        KeyPurpose::PepAssertion,
        "kms",
        950,
        950,
        0,
    );
    let plans = plan_key_rotation(&[active], &[pep_rotation_requirement()], 1_000);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, KeyRotationPlanStatus::Ready);
    assert!(plan.actions.is_empty());
}

#[test]
fn key_rotation_retires_key_after_finite_retirement_epoch() {
    let expired = key_record(
        "corp-pep-assertion",
        "pep-1",
        KeyPurpose::PepAssertion,
        "kms",
        100,
        100,
        999,
    );
    let plans = plan_key_rotation(&[expired], &[pep_rotation_requirement()], 1_000);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, KeyRotationPlanStatus::ActionRequired);
    assert_eq!(
        plan.actions[0],
        KeyRotationAction {
            action: KeyRotationActionKind::RetireExpired,
            keyring_name: "corp-pep-assertion".to_string(),
            kid: Some("pep-1".to_string()),
            reason: "retirement_epoch_elapsed".to_string(),
        }
    );
    assert_eq!(
        plan.actions[1].action,
        KeyRotationActionKind::GenerateSuccessor
    );
}

#[test]
fn key_rotation_generates_successor_inside_overlap_window() {
    let day = 24 * 60 * 60;
    let active = key_record(
        "corp-pep-assertion",
        "pep-1",
        KeyPurpose::PepAssertion,
        "kms",
        0,
        0,
        120 * day,
    );
    let plans = plan_key_rotation(&[active], &[pep_rotation_requirement()], 76 * day);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, KeyRotationPlanStatus::ActionRequired);
    assert_eq!(plan.active_kid, Some("pep-1".to_string()));
    assert_eq!(
        plan.actions,
        vec![KeyRotationAction {
            action: KeyRotationActionKind::GenerateSuccessor,
            keyring_name: "corp-pep-assertion".to_string(),
            kid: None,
            reason: "rotation_overlap_window_open".to_string(),
        }]
    );
}

#[test]
fn key_rotation_promotes_scheduled_successor_when_active_missing() {
    let successor = key_record(
        "corp-pep-assertion",
        "pep-2",
        KeyPurpose::PepAssertion,
        "hsm",
        1_000,
        2_000,
        10_000,
    );
    let plans = plan_key_rotation(&[successor], &[pep_rotation_requirement()], 1_500);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, KeyRotationPlanStatus::ActionRequired);
    assert_eq!(plan.successor_kid, Some("pep-2".to_string()));
    assert_eq!(
        plan.actions[0].action,
        KeyRotationActionKind::PromoteSuccessor
    );
    assert_eq!(plan.actions[0].kid, Some("pep-2".to_string()));
}
