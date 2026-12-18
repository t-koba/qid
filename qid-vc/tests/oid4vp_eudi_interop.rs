//! Independent EUDI-wallet OID4VP interop: qid verifier with the separately
//! maintained EUDI JVM wallet over loopback.
//!
//! Pinned wallet (Apache-2.0, v1.0.0):
//! `eu.europa.ec.eudi:eudi-lib-jvm-openid4vp-kt:1.0.0` and
//! `eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:1.0.0` from
//! `https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt`
//! and `.../eudi-lib-jvm-sdjwt-kt` (tags `v1.0.0`). Harness sources live in
//! `tests/eudi-wallet/` (`README.md`, `build.gradle.kts`, `Main.kt`).
//!
//! The Rust side keeps qid's real issuance, ephemeral holder/verifier keys
//! and CA chain, request initiation, and requester-bound result retrieval,
//! and exposes the qid test router on a loopback TCP port for the JVM
//! process. The EUDI OpenID4VP library itself resolves and validates the
//! signed `request_uri` Request Object, `x509_san_dns`/JAR, and DCQL, and
//! dispatches its own `direct_post` through a test-only Ktor `HttpSend`
//! adapter that rewrites only the known HTTPS qid request URI and verifier
//! response URI to that loopback listener (mapping `/direct_post` to qid's
//! `/vc/v1/verifier/response`); signed HTTPS URLs and x509 host/SAN checks
//! are preserved, unexpected hosts/paths are rejected, and no trust-all TLS
//! manager is used. Only ephemeral test data travels via a temporary file
//! and process args; keys, credentials, and claims are never logged.
//!
//! This test never hand-parses the JAR and never manually builds the
//! authorization response on the wallet path: DCQL comes from the
//! EUDI-resolved request (`Resolution.Success.requestObject` with
//! `request.query.credentials.value`, `credential.format.value`,
//! `credential.id`, `request.client.id.clientId`, `request.nonce`; the
//! harness requires exactly one `dc+sd-jwt` credential with only the `email`
//! `eu.europa.ec.eudi.openid4vp.dcql.ClaimPath`), selective disclosure and
//! key binding use the EUDI SD-JWT implementation
//! (`NimbusSdJwtOps.unverifiedIssuanceFrom`,
//! `DefaultSdJwtOps` `issued.present(claimPaths)` with the EUDI
//! `eu.europa.ec.eudi.sdjwt.vc.ClaimPath` set,
//! `NimbusSdJwtOps.kbJwtIssuer(ECDSASigner(holderKey), JWSAlgorithm.ES256,
//! holderKey.toPublicJWK()) { issueTime(...); audience(...);
//! claim(RFC9901.CLAIM_NONCE, nonce) }` /
//! `serializeWithKeyBinding(...).getOrThrow()`), and dispatch uses
//! `OpenId4Vp.overRedirects(...).resolveRequestUri(...)` (`Resolution`)
//! with `Consensus.PositiveConsensus(VerifiablePresentations(...))` mapping
//! `QueryId` to presentations and asserts the accepted `direct_post`
//! outcome. `OpenId4VPConfig` uses `vpFormatsSupported` and
//! `supportedClientIdPrefixes` (`X509SanDns` validates the untrusted x5c
//! leaf/intermediate path with PKIX and pins the exact test root DER).
//!
//! Ignored in the ordinary workspace matrix; the dedicated Linux CI job
//! `oid4vp-eudi-wallet` builds the pinned wallet jar and runs this test
//! explicitly with the exact test-selection guard.

#![cfg(test)]

mod common;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use common::{
    CLIENT_ID, HolderKeys, REQUEST_URI_BASE, RESPONSE_URI, ephemeral_holder,
    ephemeral_verifier_chain, fetch_c_nonce, issue_holder_credential_token, issue_request_token,
    oid4vci_proof_jwt, verifier_config,
};
use http_body_util::BodyExt;
use qid_core::{models::User, state::SharedState};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use qid_storage::{SqlRepository, prelude::*};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;
use tower::ServiceExt;

const DC_SD_JWT_CONFIGURATION_ID: &str = "qid_identity_dc_sd_jwt";
const NONCE_URI: &str = "/vc/v1/nonce/realms/issuer";

struct TestDb {
    repo: SqlRepository,
    dir: tempfile::TempDir,
}

impl TestDb {
    async fn new() -> Self {
        static SCHEMA: OnceCell<Vec<u8>> = OnceCell::const_new();
        let schema = SCHEMA
            .get_or_init(|| async {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("schema.db");
                let repo = SqlRepository::connect(&format!("sqlite:{path}", path = path.display()))
                    .await
                    .unwrap();
                let migration = repo.migrate().await;
                repo.close().await;
                migration.unwrap();
                let bytes = std::fs::read(path).unwrap();
                dir.close().unwrap();
                bytes
            })
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        std::fs::write(&path, schema).unwrap();
        let repo = SqlRepository::connect(&format!("sqlite:{path}", path = path.display()))
            .await
            .unwrap();
        Self { repo, dir }
    }

    async fn close(self) {
        self.repo.close().await;
        self.dir.close().unwrap();
    }
}

/// Private P-256 JWK (`kty`/`crv`/`x`/`y` plus `d`) for the EUDI harness's
/// Nimbus `ECKey.parse`. Derived from the same ephemeral holder key; the
/// public members match the OID4VCI proof `cnf` JWK above.
fn holder_private_jwk(holder: &HolderKeys) -> serde_json::Value {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use p256::pkcs8::DecodePrivateKey as _;
    let signing_key =
        p256::ecdsa::SigningKey::from_pkcs8_pem(&holder.private_pem).expect("holder key parses");
    let d = B64.encode(signing_key.to_bytes());
    let public = holder.cnf_jwk.as_object().expect("public jwk object");
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": public.get("x").expect("x present"),
        "y": public.get("y").expect("y present"),
        "d": d,
    })
}

fn wallet_jar_path() -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("QID_EUDI_WALLET_JAR") {
        return std::path::PathBuf::from(path);
    }
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/eudi-wallet/build/libs/eudi-wallet.jar")
}

fn java_command() -> String {
    std::env::var("JAVA").unwrap_or_else(|_| "java".to_string())
}

/// Only exact harness messages or fixed JVM categories may reach assertions.
const JVM_LINKAGE: &str = "eudi-wallet: JVM linkage failed";
const JVM_LAUNCH: &str = "eudi-wallet: JVM launch failed";
const EUDI_WALLET_FAILURE_REASONS: &[&str] = &[
    JVM_LINKAGE,
    "eudi-wallet: startup failed",
    "eudi-wallet: client initialization failed",
    "eudi-wallet: configuration failed",
    "eudi-wallet: wallet execution failed",
    "eudi-wallet: credential cannot satisfy dcql query",
    "eudi-wallet: credential is malformed",
    "eudi-wallet: dcql claims are missing",
    "eudi-wallet: dcql holder binding is not required",
    "eudi-wallet: dcql query is unexpected",
    "eudi-wallet: dcql vct is unexpected",
    "eudi-wallet: direct_post did not return a posted outcome",
    "eudi-wallet: direct_post dispatch failed",
    "eudi-wallet: direct_post was rejected",
    "eudi-wallet: holder key is malformed",
    "eudi-wallet: input is malformed",
    "eudi-wallet: loopback mapping is malformed",
    "eudi-wallet: pinned root is malformed",
    "eudi-wallet: presentation binding failed",
    "eudi-wallet: request is invalid",
    "eudi-wallet: request is malformed",
    "eudi-wallet: request resolution failed",
    "eudi-wallet: response mode is unexpected",
    "eudi-wallet: usage: eudi-wallet <input-json>",
    "eudi-wallet: wallet refuses unexpected host or path",
    "eudi-wallet: wallet refuses unexpected request method",
    "eudi-wallet: wallet refuses unexpected response method",
];

const EUDI_WALLET_GENERIC_FAILURE: &str = "eudi-wallet: wallet failed";

/// Before main runs the JVM may emit only a launcher error or exception.
/// Prefer explicit harness errors and never return any part of stderr.
fn eudi_wallet_failure_reason(stderr: &str) -> &'static str {
    let mut fallback = EUDI_WALLET_GENERIC_FAILURE;
    for line in stderr.lines().map(str::trim) {
        if let Some(reason) = EUDI_WALLET_FAILURE_REASONS
            .iter()
            .find(|reason| **reason == line)
        {
            return reason;
        }
        let exception = line
            .strip_prefix("Exception in thread \"main\" ")
            .or_else(|| line.strip_prefix("Caused by: "))
            .unwrap_or(line);
        if matches!(
            exception.split(':').next(),
            Some(
                "java.lang.NoClassDefFoundError"
                    | "java.lang.ClassNotFoundException"
                    | "java.lang.NoSuchMethodError"
                    | "java.lang.NoSuchFieldError"
                    | "java.lang.UnsupportedClassVersionError"
                    | "java.lang.ExceptionInInitializerError"
                    | "java.lang.LinkageError"
                    | "java.util.ServiceConfigurationError"
            )
        ) || line.starts_with("Error: LinkageError occurred while loading main class ")
        {
            fallback = JVM_LINKAGE;
        } else if fallback != JVM_LINKAGE
            && [
                "Error: Unable to access jarfile ",
                "Error: Invalid or corrupt jarfile ",
                "Error: Could not find or load main class ",
                "Error: Unable to initialize main class ",
                "Error: Could not create the Java Virtual Machine.",
                "no main manifest attribute, in ",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        {
            fallback = JVM_LAUNCH;
        }
    }
    fallback
}

#[test]
fn eudi_wallet_failure_reason_returns_only_fixed_messages() {
    for (stderr, expected) in [
        (
            "Error: Unable to access jarfile /tmp/example.jar",
            JVM_LAUNCH,
        ),
        (
            "Error: Unable to initialize main class Example\nCaused by: java.lang.NoClassDefFoundError: private/Class",
            JVM_LINKAGE,
        ),
        (
            "Exception in thread \"main\" java.lang.NoSuchMethodError: details",
            JVM_LINKAGE,
        ),
        (
            "java.lang.LinkageError: details\neudi-wallet: configuration failed",
            "eudi-wallet: configuration failed",
        ),
    ] {
        assert_eq!(eudi_wallet_failure_reason(stderr), expected);
    }
    assert_eq!(
        eudi_wallet_failure_reason("eudi-wallet: request resolution failed\n"),
        "eudi-wallet: request resolution failed"
    );
    assert_eq!(
        eudi_wallet_failure_reason("  eudi-wallet: direct_post was rejected  \n"),
        "eudi-wallet: direct_post was rejected"
    );
    // First recognized line wins while surrounding noise is ignored.
    assert_eq!(
        eudi_wallet_failure_reason(
            "some startup noise\neudi-wallet: dcql query is unexpected\nmore noise\n"
        ),
        "eudi-wallet: dcql query is unexpected"
    );
    // Unrelated output is discarded: stack traces, dynamic exceptions, URLs,
    // file paths, and credential/claim/key data all fall back.
    for untrusted in [
        "",
        "   \n   ",
        "eudi-wallet: dispatch accepted",
        "eudi-wallet: request resolution failed: extra detail",
        "eudi-wallet:request resolution failed",
        "request resolution failed",
        "Exception in thread \"main\" java.lang.IllegalStateException: request resolution failed",
        "\tat qid.eudiwallet.MainKt.runWallet(Main.kt:42)",
        "https://id.example.com/vc/v1/verifier/request/abc",
        "/tmp/wallet-input123.json",
        "holder key d=AAAAAAAAAAAAAAAA",
        "email=holder@example.com",
    ] {
        assert_eq!(
            eudi_wallet_failure_reason(untrusted),
            EUDI_WALLET_GENERIC_FAILURE,
            "untrusted output must fall back: {untrusted:?}"
        );
    }
}

#[tokio::test]
#[ignore = "Linux CI builds the pinned EUDI wallet jar and runs this interop explicitly"]
async fn eudi_wallet_presentation_round_trip() {
    let (verifier_pem, verifier_x5c, trusted_roots) = ephemeral_verifier_chain();
    assert_eq!(trusted_roots.len(), 1, "wallet pins one test root");
    let holder = ephemeral_holder();
    let holder_private_jwk = holder_private_jwk(&holder);

    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
    let tenant: qid_core::tenant::TenantId = "tenant-1".into();
    for realm in ["verifier", "issuer"] {
        let realm_id: qid_core::tenant::RealmId = realm.into();
        repo.create_realm(
            &tenant,
            &realm_id,
            &format!("https://id.example.com/realms/{realm}"),
            Some(&format!("{realm} realm")),
        )
        .await
        .unwrap();
    }
    let verifier_user = User {
        id: "verifier-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("verifier@example.com".to_string()),
        email_verified: true,
        display_name: Some("Verifier User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&verifier_user).await.unwrap();
    let holder_user = User {
        id: "wallet-holder".to_string(),
        realm_id: "issuer".to_string(),
        email: Some("holder@example.com".to_string()),
        email_verified: true,
        display_name: Some("Holder User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&holder_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config(verifier_x5c);
    // The verifier is configured for exactly the email claim; the EUDI
    // harness independently requires the resolved DCQL to ask only for it.
    assert_eq!(
        config.realms[0].protocols.vc.verifier.requested_claims,
        vec!["email".to_string()],
        "verifier requests only email"
    );
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(LocalSigner::from_ec_pem("vc-verifier", verifier_pem.as_bytes()).unwrap()),
    );
    let issuer_key = generate_es256("vc-issuer").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-issuer", issuer_key.private_pem.as_bytes()).unwrap());
    state
        .vc_issuer_signers
        .insert("issuer".into(), issuer_signer.clone());
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());

    // Wallet credential from qid's real OID4VCI nonce and credential routes
    // with the fresh ephemeral holder key and a valid proof.
    let holder_token = issue_holder_credential_token(&state, &holder_user).await;
    let c_nonce = fetch_c_nonce(&app, NONCE_URI).await;
    let proof = oid4vci_proof_jwt(&holder.private_pem, &holder.cnf_jwk, &c_nonce);
    let credential_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {holder_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": DC_SD_JWT_CONFIGURATION_ID,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let credential_response = app.clone().oneshot(credential_request).await.unwrap();
    assert_eq!(credential_response.status(), StatusCode::OK);
    let credential_bytes = credential_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let credential_json: serde_json::Value = serde_json::from_slice(&credential_bytes).unwrap();
    let compact = credential_json["credentials"][0]["credential"]
        .as_str()
        .expect("compact credential")
        .to_string();
    assert!(compact.contains('~'), "dc+sd-jwt compact uses ~ separators");

    // Initiate through the real request endpoint.
    let token = issue_request_token(&state, &verifier_user).await;
    let initiation = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let initiation_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let request_uri = initiation_json["request_uri"].as_str().unwrap().to_string();
    let wallet_client_id = initiation_json["client_id"].as_str().unwrap().to_string();
    let state_token = initiation_json["state"].as_str().unwrap().to_string();
    assert_eq!(
        wallet_client_id, CLIENT_ID,
        "initiation client_id must match configuration"
    );
    assert!(
        request_uri.starts_with(REQUEST_URI_BASE),
        "request_uri keeps its qid path"
    );

    // Wallet launch uses the initiation values verbatim: by-reference
    // `request_uri` with no inline `request` object.
    let mut auth_url: url::Url = "openid4vp://authorize".parse().unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &wallet_client_id)
        .append_pair("request_uri", &request_uri)
        .finish();
    let pairs: HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some(CLIENT_ID),
        "outer client_id must match verifier"
    );
    assert!(
        !pairs.contains_key("request"),
        "wallet uses by-reference request_uri, not an inline request"
    );
    let deep_link = auth_url.to_string();

    // Expose the same router on a loopback TCP port for the JVM wallet. The
    // session lives in the shared state, so initiation via the in-process
    // router is visible to the loopback listener.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("read loopback port").port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_app = app.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, serve_app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // Ephemeral wallet input only: no keys, credentials, or claims are
    // logged by this test. The temporary file is removed on close.
    use base64::{Engine, engine::general_purpose::STANDARD};
    use x509_cert::der::Encode as _;
    let root_der = trusted_roots[0].to_der().expect("root DER encodes");
    let input = serde_json::json!({
        "deepLink": deep_link,
        "credential": compact,
        "holderPrivateJwk": holder_private_jwk,
        "trustedRootDer": STANDARD.encode(&root_der),
        "requestUri": request_uri,
        "responseUri": RESPONSE_URI,
        "loopbackBase": format!("http://127.0.0.1:{port}"),
    });
    let mut input_file = tempfile::NamedTempFile::new().expect("wallet input file");
    use std::io::Write as _;
    write!(input_file, "{input}").expect("write wallet input");
    input_file.flush().expect("flush wallet input");
    let input_path = input_file.path().to_path_buf();

    let jar = wallet_jar_path();
    assert!(
        jar.is_file(),
        "EUDI wallet jar is missing: build it first (see tests/eudi-wallet/README.md)"
    );
    let output = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::process::Command::new(java_command())
            .arg("-jar")
            .arg(&jar)
            .arg(&input_path)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output(),
    )
    .await;
    // Drop ephemeral inputs and stop the fixture even when the wallet fails.
    drop(input_file);
    let _ = shutdown_tx.send(());
    match tokio::time::timeout(Duration::from_secs(10), &mut server).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => panic!("fixture server failed: {error}"),
        Ok(Err(error)) => panic!("fixture server task failed: {error}"),
        Err(_) => {
            server.abort();
            let _ = server.await;
            panic!("fixture server shutdown timed out");
        }
    }

    let output = output
        .expect("EUDI wallet run timed out")
        .unwrap_or_else(|_| panic!("{JVM_LAUNCH}"));
    assert!(
        output.status.success(),
        "EUDI wallet exited without completing direct_post ({}: {})",
        output.status,
        eudi_wallet_failure_reason(&String::from_utf8_lossy(&output.stderr))
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line == "eudi-wallet: dispatch accepted"),
        "EUDI wallet did not report an accepted direct_post outcome"
    );

    // Read the result through the initiating requester identity. The EUDI
    // wallet outcome is accepted only if qid parked verified email and
    // nothing else.
    let result_token = issue_request_token(&state, &verifier_user).await;
    let result_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/result/{state_token}"))
                .header("authorization", format!("Bearer {result_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(result_response.status(), StatusCode::OK);
    let result_body = result_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let result_json: serde_json::Value = serde_json::from_slice(&result_body).unwrap();
    let verified = result_json["verified_claims"].as_object().unwrap();
    assert_eq!(
        verified.get("email").and_then(|v| v.as_str()),
        Some("holder@example.com")
    );
    assert!(
        !verified.contains_key("name"),
        "only requested claims are returned"
    );
    assert!(
        !verified.contains_key("sub"),
        "only requested claims are returned"
    );
    let result_text = serde_json::to_string(&result_json).unwrap();
    assert!(!result_text.contains("Holder User"));
    assert!(!result_text.contains("wallet-holder"));

    db.close().await;
}
