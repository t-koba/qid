use super::*;

#[test]
fn key_rotation_plan_parses_cli_inventory_and_rejects_shared_local_pep_keyring() {
    let inventory = vec![
        parse_keyring_inventory_record(
            "corp,corp-shared,shared-1,pep_assertion,local,100,100,10000",
        )
        .expect("PEP inventory"),
        parse_keyring_inventory_record("corp,corp-shared,shared-2,oidc_token,local,100,100,10000")
            .expect("oidc inventory"),
    ];
    let requirement = parse_key_rotation_requirement("corp,pep_assertion,90,14,true,true")
        .expect("rotation requirement");

    let plans = plan_key_rotation(&inventory, &[requirement], 1_000);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, qid_ops::KeyRotationPlanStatus::Rejected);
    assert_eq!(plan.realm_id, "corp");
    assert_eq!(plan.purpose, KeyPurpose::PepAssertion);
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
fn key_rotation_plan_parser_rejects_ambiguous_fields() {
    let err = parse_keyring_inventory_record("corp,corp-main,kid-1,pep_assertion,local,100,100")
        .expect_err("short inventory should fail");
    assert!(err.to_string().contains("8 or 9 fields"));

    let requirement = parse_key_rotation_requirement("corp,pep_assertion,90,91,true,true")
        .expect("requirement parsing");
    let plan = plan_key_rotation(&[], &[requirement], 1_000);

    assert_eq!(plan[0].status, qid_ops::KeyRotationPlanStatus::Rejected);
    assert!(
        plan[0]
            .reasons
            .contains(&"invalid_overlap_exceeds_max_age".to_string())
    );
}

#[test]
fn keys_encrypt_default_output_path_appends_enc() {
    assert_eq!(
        encrypted_key_path(Path::new("/tmp/signing-key.pem")),
        Path::new("/tmp/signing-key.pem.enc")
    );
}

#[test]
fn keys_passphrase_file_trims_trailing_newlines_only() {
    let dir = std::env::temp_dir().join(format!("qidc-passphrase-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("passphrase");
    std::fs::write(&path, "secret passphrase\n\n").expect("write passphrase");

    let passphrase = read_key_passphrase(Some(&path)).expect("read passphrase");

    assert_eq!(passphrase, b"secret passphrase");
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
}

#[test]
fn keys_rotate_paths_are_sanitized() {
    let (encrypted, public, jwk) =
        rotation_key_paths(Path::new("/tmp/keys"), "corp/main", "EdDSA", "kid:1");

    assert_eq!(
        encrypted,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.pem.enc")
    );
    assert_eq!(
        public,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.pub.pem")
    );
    assert_eq!(
        jwk,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.jwk.json")
    );
}

#[test]
fn keys_rotate_rejects_unsupported_local_algorithm() {
    let err = match generate_local_signing_key("kid-1", "RS256") {
        Ok(_) => panic!("unsupported local key alg"),
        Err(err) => err,
    };

    assert!(
        err.to_string()
            .contains("local key rotation algorithm RS256 is not supported")
    );
}
