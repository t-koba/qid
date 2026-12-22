use crate::*;

pub(crate) async fn run_keys(command: KeysCommand) -> anyhow::Result<()> {
    match command {
        KeysCommand::Encrypt(key_args) => run_keys_encrypt(key_args).await,
        KeysCommand::Status(key_args) => run_keys_status(key_args).await,
        KeysCommand::Rotate(key_args) => run_keys_rotate(key_args).await,
    }
}

pub(crate) async fn run_keys_encrypt(key_args: KeysEncryptArgs) -> anyhow::Result<()> {
    let output = key_args
        .output
        .unwrap_or_else(|| encrypted_key_path(&key_args.input));
    if output.exists() && !key_args.force {
        anyhow::bail!(
            "output encrypted key already exists: {} (use --force to overwrite)",
            output.display()
        );
    }
    let passphrase = read_key_passphrase(key_args.passphrase_file.as_deref())?;
    let protector = PassphraseProtector::new(passphrase)?;
    let mut plaintext = std::fs::read_to_string(&key_args.input)
        .with_context(|| format!("failed to read key {}", key_args.input.display()))?;
    let encrypted = protector
        .seal(&plaintext, &key_args.kid, &key_args.alg)
        .context("failed to encrypt key")?;
    plaintext.zeroize();
    std::fs::write(&output, serialize_encrypted_key(&encrypted)?)
        .with_context(|| format!("failed to write encrypted key {}", output.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "encrypted",
            "input": key_args.input,
            "output": output,
            "kid": encrypted.kid,
            "alg": encrypted.alg,
            "version": encrypted.version,
        }))?
    );
    Ok(())
}

pub(crate) async fn run_keys_status(key_args: KeysStatusArgs) -> anyhow::Result<()> {
    let content = std::fs::read_to_string(&key_args.key)
        .with_context(|| format!("failed to read key {}", key_args.key.display()))?;
    let status = match parse_encrypted_key(&content) {
        Ok(encrypted) => serde_json::json!({
            "encrypted": true,
            "path": key_args.key,
            "version": encrypted.version,
            "kid": encrypted.kid,
            "alg": encrypted.alg,
            "created_at": encrypted.created_at,
        }),
        Err(_) => serde_json::json!({
            "encrypted": false,
            "path": key_args.key,
            "contains_private_key_pem": content.contains("PRIVATE KEY"),
        }),
    };
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

pub(crate) async fn run_keys_rotate(key_args: KeysRotateArgs) -> anyhow::Result<()> {
    let kid = key_args
        .kid
        .unwrap_or_else(|| format!("{}-{}", key_args.keyring, ulid::Ulid::new()));
    std::fs::create_dir_all(&key_args.output_dir).with_context(|| {
        format!(
            "failed to create key output directory {}",
            key_args.output_dir.display()
        )
    })?;
    let (encrypted_path, public_path, jwk_path) =
        rotation_key_paths(&key_args.output_dir, &key_args.keyring, &key_args.alg, &kid);
    if !key_args.force {
        for path in [&encrypted_path, &public_path, &jwk_path] {
            if path.exists() {
                anyhow::bail!(
                    "rotation key output already exists: {} (use --force to overwrite)",
                    path.display()
                );
            }
        }
    }

    let passphrase = read_key_passphrase(key_args.passphrase_file.as_deref())?;
    let protector = PassphraseProtector::new(passphrase)?;
    let mut generated = generate_local_signing_key(&kid, &key_args.alg)?;
    let encrypted = protector
        .seal(&generated.private_pem, &generated.kid, &key_args.alg)
        .context("failed to encrypt successor key")?;
    generated.private_pem.zeroize();

    std::fs::write(&encrypted_path, serialize_encrypted_key(&encrypted)?)
        .with_context(|| format!("failed to write encrypted key {}", encrypted_path.display()))?;
    std::fs::write(&public_path, generated.public_pem.as_bytes())
        .with_context(|| format!("failed to write public key {}", public_path.display()))?;
    std::fs::write(
        &jwk_path,
        serde_json::to_string_pretty(&generated.public_jwk)?,
    )
    .with_context(|| format!("failed to write public JWK {}", jwk_path.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "successor_generated",
            "keyring": key_args.keyring,
            "kid": encrypted.kid,
            "alg": encrypted.alg,
            "encrypted_key": encrypted_path,
            "public_key": public_path,
            "public_jwk": jwk_path,
        }))?
    );
    Ok(())
}
