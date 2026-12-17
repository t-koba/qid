#[cfg(test)]
mod host_tests {
    use super::super::split_host_header;

    #[test]
    fn host_header_matching_is_case_insensitive_with_default_port_equivalence() {
        assert_eq!(
            split_host_header("PS.EXAMPLE.COM"),
            Some(("ps.example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_header("ps.example.com:443"),
            Some(("ps.example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_header("ps.example.com:8443"),
            Some(("ps.example.com".to_string(), 8443))
        );
    }
}

#[cfg(test)]
mod signing_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::super::*;

    use qid_storage::SqlRepository;
    use std::fs;
    use tokio::sync::OnceCell;

    pub(super) struct TestDirectory(pub(super) std::path::PathBuf);

    impl TestDirectory {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir().join(format!("qid_aauth_{}", ulid::Ulid::new()));
            fs::create_dir(&path).expect("create isolated AAuth test directory");
            Self(path)
        }

        pub(super) async fn repository(&self) -> SqlRepository {
            // Cache only the closed, unseeded database. Each fixture mutates its own copy.
            static SCHEMA: OnceCell<Vec<u8>> = OnceCell::const_new();
            let schema = SCHEMA
                .get_or_init(|| async {
                    let dir = TestDirectory::new();
                    let path = dir.0.join("schema.db");
                    let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                        .await
                        .expect("connect AAuth schema template");
                    repo.migrate().await.expect("migrate AAuth schema template");
                    repo.close().await;
                    for suffix in ["-wal", "-shm", "-journal"] {
                        assert!(
                            !dir.0.join(format!("schema.db{suffix}")).exists(),
                            "AAuth schema template retained a SQLite sidecar"
                        );
                    }
                    fs::read(path).expect("read AAuth schema template")
                })
                .await;
            let path = self.0.join("aauth.db");
            fs::write(&path, schema).expect("copy AAuth schema template");
            SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .expect("connect AAuth fixture")
        }

        pub(super) fn remove_now(mut self) {
            let path = std::mem::take(&mut self.0);
            Self::remove(&path).expect("remove AAuth fixture directory");
        }

        fn remove(path: &std::path::Path) -> std::io::Result<()> {
            // SQLite workers can briefly retain file handles on Windows.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                match fs::remove_dir_all(path) {
                    Err(_) if cfg!(windows) && std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    result => return result,
                }
            }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            // Fixtures normally close their pools and remove explicitly. Cleanup
            // here is best effort for unwinding, shared handles and the template.
            if !self.0.as_os_str().is_empty()
                && let Err(error) = Self::remove(&self.0)
                && !std::thread::panicking()
            {
                eprintln!(
                    "warning: could not remove AAuth test directory {}: {error}",
                    self.0.display()
                );
            }
        }
    }

    pub(super) const ISSUER: &str = "https://ps.example.com";

    pub(super) fn components() -> [&'static str; 4] {
        ["@method", "@authority", "@path", "signature-key"]
    }

    pub(super) fn ed_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_eddsa("test-ed").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    pub(super) fn ec_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_es256("test-ec").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    pub(super) fn ed_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(private_pem).expect("ed test key");
        use ed25519_dalek::Signer as _;
        let signature: ed25519_dalek::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    pub(super) fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use p256::pkcs8::DecodePrivateKey as _;
        let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    pub(super) fn hwk(public_jwk: &serde_json::Value) -> String {
        use base64::Engine as _;
        format!(
            "hwk={}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(public_jwk).unwrap())
        )
    }

    pub(super) fn input(
        label: &str,
        components: &[&str],
        created: u64,
        alg: Option<&str>,
    ) -> String {
        let mut out = format!(
            "{label}=({})",
            components
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        out.push_str(&format!(";created={created}"));
        if let Some(alg) = alg {
            out.push_str(&format!(";alg=\"{alg}\""));
        }
        out
    }

    pub(super) fn sig(label: &str, raw: &[u8]) -> String {
        use base64::Engine as _;
        format!(
            "{label}=:{}:",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    /// Hand-rolled signature base from the documented format (independent of
    /// [`signature_base`): pins the wire encoding the signer must produce.
    pub(super) fn hand_base(
        method: &str,
        authority: &str,
        path: &str,
        key: &str,
        digest: &str,
        params_text: &str,
        order: &[&str],
    ) -> Vec<u8> {
        let mut lines = Vec::new();
        for component in order {
            let value = match *component {
                "@method" => method.to_ascii_uppercase(),
                "@authority" => authority.to_ascii_lowercase(),
                "@path" => path.to_owned(),
                "content-digest" => digest.to_owned(),
                "signature-key" => key.to_owned(),
                _ => unreachable!("test covered set"),
            };
            lines.push(format!("\"{component}\": {value}"));
        }
        lines.push(format!("\"@signature-params\": {params_text}"));
        lines.join("\n").into_bytes()
    }

    pub(super) fn post_components() -> [&'static str; 5] {
        [
            "@method",
            "@authority",
            "@path",
            "content-digest",
            "signature-key",
        ]
    }

    pub(super) fn content_digest_value(body: &[u8]) -> String {
        use base64::Engine as _;
        use sha2::Digest as _;
        format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn signed_request(
        method: &str,
        authority: &str,
        path: &str,
        public_jwk: &serde_json::Value,
        sign: impl Fn(&[u8]) -> Vec<u8>,
        label: &str,
        components: &[&str],
        created: u64,
        alg: Option<&str>,
    ) -> AauthSignedRequest {
        let key = hwk(public_jwk);
        let signature_input = input(label, components, created, alg);
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(method, authority, path, &key, "", &params_text, components);
        AauthSignedRequest {
            method: method.to_owned(),
            authority: authority.to_ascii_lowercase(),
            path: path.to_owned(),
            signature_key: key,
            signature_input,
            signature: sig(label, &sign(&base)),
            content_digest: None,
        }
    }
}

#[cfg(test)]
mod agent_verify_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::super::*;
    use super::signing_support::*;
    use qid_core::models::{AuditEvent, User};
    use qid_storage::SqlRepository;
    use qid_storage::prelude::{CiamRepository, RealmRepository, UserRepository};

    const NOW: u64 = 1_700_000_000;

    struct Fixture {
        repo: SqlRepository,
        realm: qid_core::tenant::RealmId,
        dir: TestDirectory,
    }

    impl Fixture {
        async fn close(self) {
            self.repo.close().await;
            self.dir.remove_now();
        }
    }

    fn audit(id: &str, action: &str) -> AuditEvent {
        AuditEvent {
            id: id.into(),
            realm_id: Some("r".into()),
            actor: "admin".into(),
            action: format!("aauth.agent_enrollment.{action}"),
            target_type: "user".into(),
            target_id: "owner".into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: NOW,
            previous_hash: None,
            event_hash: None,
        }
    }

    async fn fixture() -> Fixture {
        let dir = TestDirectory::new();
        let repo = dir.repository().await;
        repo.create_realm(&"tenant".into(), &"r".into(), "https://r.example.org", None)
            .await
            .expect("realm");
        repo.create_user(&User {
            id: "owner".into(),
            realm_id: "r".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("user");
        Fixture {
            repo,
            realm: qid_core::tenant::RealmId::from("r"),
            dir,
        }
    }

    async fn enroll(
        fixture: &Fixture,
        agent: &str,
        public_jwk: serde_json::Value,
        created: u64,
        expires: u64,
    ) {
        fixture
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: "r".into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: agent.into(),
                    user_id: "owner".into(),
                    public_key_jwk: public_jwk,
                    created_at_epoch_seconds: created,
                    expires_at_epoch_seconds: expires,
                    revoked_at_epoch_seconds: None,
                },
                &audit(&format!("put-{agent}"), "put"),
            )
            .await
            .expect("enroll");
    }

    async fn verify(
        fixture: &Fixture,
        request: &AauthSignedRequest,
        now: u64,
    ) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError> {
        verify_agent_request(&fixture.repo, &fixture.realm, ISSUER, request, now).await
    }

    #[test]
    fn golden_signature_base_shape() {
        let request = AauthSignedRequest {
            method: "get".into(),
            authority: "ps.example.com".into(),
            path: "/resource".into(),
            signature_key: "hwk=KEY".into(),
            signature_input: String::new(),
            signature: String::new(),
            content_digest: None,
        };
        let params = "(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\"";
        let base = signature_base(&request, &components().map(str::to_owned), params);
        assert_eq!(
            String::from_utf8(base).unwrap(),
            "\"@method\": GET\n\
             \"@authority\": ps.example.com\n\
             \"@path\": /resource\n\
             \"signature-key\": hwk=KEY\n\
             \"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\""
        );
    }

    #[tokio::test]
    async fn valid_ed25519_verifies_and_returns_enrollment() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        let enrollment = verify(&fixture, &request, NOW)
            .await
            .expect("valid ed25519");
        assert_eq!(enrollment.agent_id, "aauth:alice@example.com");
        fixture.close().await;
    }

    #[tokio::test]
    async fn valid_es256_verifies() {
        let fixture = fixture().await;
        let (public_jwk, private) = ec_keys();
        enroll(
            &fixture,
            "aauth:bob@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ec_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("ES256"),
        );
        let enrollment = verify(&fixture, &request, NOW).await.expect("valid es256");
        assert_eq!(enrollment.agent_id, "aauth:bob@example.com");
        fixture.close().await;
    }

    /// P-256 order `n` (mirrors `super::P256_ORDER`) for the malleability test.
    const TEST_P256_ORDER: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];

    /// Flip an ES256 `r || s` encoding to its `(r, n - s)` malleation.
    fn flip_es256_s(raw: &[u8]) -> Vec<u8> {
        assert_eq!(raw.len(), 64);
        let (r, s) = raw.split_at(32);
        let mut flipped = [0u8; 32];
        let mut borrow: i16 = 0;
        for i in (0..32).rev() {
            let diff = TEST_P256_ORDER[i] as i16 - s[i] as i16 - borrow;
            if diff < 0 {
                flipped[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                flipped[i] = diff as u8;
                borrow = 0;
            }
        }
        assert_ne!(&flipped, s, "degenerate s (0 or n) cannot be malleated");
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(r);
        out.extend_from_slice(&flipped);
        out
    }

    /// Recover the raw signature bytes from a `sig1=:<base64>:` header value.
    fn raw_of(request: &AauthSignedRequest) -> Vec<u8> {
        use base64::Engine as _;
        let value = &request.signature;
        let encoded = value
            .strip_prefix("sig1=:")
            .and_then(|rest| rest.strip_suffix(':'))
            .expect("test sig shape");
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("test sig decodes")
    }

    #[tokio::test]
    async fn es256_high_s_malleation_shares_replay_key() {
        let fixture = fixture().await;
        let (public_jwk, private) = ec_keys();
        enroll(
            &fixture,
            "aauth:bob@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ec_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("ES256"),
        );
        // The genuine low-or-high-S request verifies exactly once.
        verify(&fixture, &request, NOW)
            .await
            .expect("original ES256 accepted once");
        // The `s -> n - s` malleation still verifies cryptographically (the
        // profile accepts both encodings), so re-encode it as the `Signature`
        // header and send it through the real verifier: it must be rejected
        // as a replay, not accepted a second time.
        let raw = raw_of(&request);
        let malleated_raw = flip_es256_s(&raw);
        assert_ne!(raw, malleated_raw);
        // Prove the acceptance-semantics premise independently of the replay
        // layer: the malleated encoding verifies against the same base.
        let params_text =
            request.signature_input[request.signature_input.find('(').unwrap()..].to_owned();
        let base = signature_base(&request, &components().map(str::to_owned), &params_text);
        qid_crypto::jwk::verify_es256_signature(&public_jwk, &base, &malleated_raw)
            .expect("malleated ES256 still verifies");
        let mut malleated = request.clone();
        malleated.signature = sig("sig1", &malleated_raw);
        assert_eq!(
            verify(&fixture, &malleated, NOW).await,
            Err(AauthVerifyError::InvalidSignature),
            "malleated replay rejected"
        );
        // A canonical low-S request on a fresh timestamp still verifies once.
        let fresh = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| {
                let raw = ec_sign(&private, base);
                let (r, s) = raw.split_at(32);
                if s > super::super::P256_ORDER_HALF.as_slice() {
                    flip_es256_s(&raw)
                } else {
                    let mut low = Vec::with_capacity(64);
                    low.extend_from_slice(r);
                    low.extend_from_slice(s);
                    low
                }
            },
            "sig1",
            &components(),
            NOW + 1,
            Some("ES256"),
        );
        verify(&fixture, &fresh, NOW + 1)
            .await
            .expect("low-S ES256 accepted once");
        fixture.close().await;
    }

    #[tokio::test]
    async fn tampered_components_rejected() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let base_request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        for mut tampered in [
            base_request.clone(),
            base_request.clone(),
            base_request.clone(),
        ] {
            tampered.path = "/other".into();
            assert_eq!(
                verify(&fixture, &tampered, NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.method = "POST".into();
            assert_eq!(
                verify(&fixture, &tampered, NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.authority = "evil.example.com".into();
            assert_eq!(
                verify(&fixture, &tampered, NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn wrong_private_key_and_unknown_key() {
        let fixture = fixture().await;
        let (public_jwk, _) = ed_keys();
        let (_, other_private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // Presented key is enrolled, but the signature comes from another key.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&other_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidSignature)
        );
        // A valid signature from an unenrolled key is unknown_key, not a
        // signature failure.
        let (stranger_jwk, stranger_private) = ed_keys();
        let stranger = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &stranger_jwk,
            |base| ed_sign(&stranger_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &stranger, NOW).await,
            Err(AauthVerifyError::UnknownKey)
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn unusable_enrollments_rejected_without_disclosure() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        // Revoked after enrollment.
        enroll(
            &fixture,
            "aauth:revoked@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        fixture
            .repo
            .revoke_aauth_agent_enrollment(
                &fixture.realm,
                ISSUER,
                "aauth:revoked@example.com",
                NOW - 10,
                &audit("revoke", "revoke"),
            )
            .await
            .expect("revoke");
        // Already expired and not yet valid enrollments. All three share
        // the key, so thumbprint lookup finds the smallest agent_id and
        // usability fails there; exercise each state directly by looking
        // the enrollment up through the repository instead.
        enroll(
            &fixture,
            "aauth:old@example.com",
            public_jwk.clone(),
            NOW - 200,
            NOW - 10,
        )
        .await;
        enroll(
            &fixture,
            "aauth:future@example.com",
            public_jwk.clone(),
            NOW + 100,
            NOW + 3600,
        )
        .await;
        for agent in [
            "aauth:revoked@example.com",
            "aauth:old@example.com",
            "aauth:future@example.com",
        ] {
            let enrollment = fixture
                .repo
                .aauth_agent_enrollment(&fixture.realm, ISSUER, agent)
                .await
                .expect("lookup")
                .expect("enrolled");
            assert!(!enrollment.is_usable_at(NOW), "{agent}");
        }
        // End to end: the revoked binding denies as invalid_key with no state
        // disclosure, using a dedicated key so lookup is unambiguous.
        let (solo_jwk, solo_private) = ed_keys();
        enroll(
            &fixture,
            "aauth:solo@example.com",
            solo_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        fixture
            .repo
            .revoke_aauth_agent_enrollment(
                &fixture.realm,
                ISSUER,
                "aauth:solo@example.com",
                NOW - 10,
                &AuditEvent {
                    target_id: "owner".into(),
                    ..audit("revoke-solo", "revoke")
                },
            )
            .await
            .expect("revoke solo");
        let _ = private;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &solo_jwk,
            |base| ed_sign(&solo_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn stale_created_rejected_at_window_edges() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 7200,
        )
        .await;
        for created in [NOW - 61, NOW + 61] {
            let request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                created,
                Some("EdDSA"),
            );
            assert_eq!(
                verify(&fixture, &request, NOW).await,
                Err(AauthVerifyError::InvalidSignature),
                "created={created}"
            );
        }
        for created in [NOW - 60, NOW, NOW + 60] {
            let request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                created,
                Some("EdDSA"),
            );
            verify(&fixture, &request, NOW).await.expect("fresh");
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn replayed_pair_rejected() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify(&fixture, &request, NOW).await.expect("first");
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidSignature)
        );
        // A distinct request signed in the same second (different path,
        // hence a different signature) is not a replay.
        let other_path = signed_request(
            "GET",
            "ps.example.com",
            "/other-resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify(&fixture, &other_path, NOW)
            .await
            .expect("distinct same-second request");
        // A new timestamp is a new pair and verifies.
        let again = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW + 1,
            Some("EdDSA"),
        );
        verify(&fixture, &again, NOW + 1).await.expect("fresh pair");
        fixture.close().await;
    }

    #[tokio::test]
    async fn replay_state_is_shared_across_repository_handles() {
        // Two independent repository handles over one shared SQLite file
        // stand in for two daemon instances on one authority: the replay
        // record written by the first verify must reject the same signature
        // on the second handle.
        let dir = TestDirectory::new();
        let url = format!("sqlite:{}", dir.0.join("shared.db").display());
        let first = SqlRepository::connect(&url)
            .await
            .expect("connect first handle");
        first.migrate().await.expect("migrate first handle");
        let second = SqlRepository::connect(&url)
            .await
            .expect("connect second handle");
        second.migrate().await.expect("migrate second handle");
        let realm = qid_core::tenant::RealmId::from("r");
        first
            .create_realm(&"tenant".into(), &"r".into(), "https://r.example.org", None)
            .await
            .expect("realm");
        first
            .create_user(&User {
                id: "owner".into(),
                realm_id: "r".into(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .expect("user");
        let (public_jwk, private) = ed_keys();
        first
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: "r".into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: "aauth:alice@example.com".into(),
                    user_id: "owner".into(),
                    public_key_jwk: public_jwk.clone(),
                    created_at_epoch_seconds: NOW - 100,
                    expires_at_epoch_seconds: NOW + 3600,
                    revoked_at_epoch_seconds: None,
                },
                &audit("put-shared", "put"),
            )
            .await
            .expect("enroll");
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify_agent_request(&first, &realm, ISSUER, &request, NOW)
            .await
            .expect("first instance accepts");
        assert_eq!(
            verify_agent_request(&second, &realm, ISSUER, &request, NOW).await,
            Err(AauthVerifyError::InvalidSignature),
            "replay via the second instance rejects"
        );
        // The second handle is functional: a distinct request verifies
        // through it.
        let other = signed_request(
            "GET",
            "ps.example.com",
            "/other-resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify_agent_request(&second, &realm, ISSUER, &other, NOW)
            .await
            .expect("second instance verifies fresh request");
        first.close().await;
        second.close().await;
        dir.remove_now();
    }

    #[tokio::test]
    async fn component_set_problems_are_invalid_input() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        for covered in [
            vec!["@method", "@authority", "@path"],
            vec!["@method", "@authority", "@path", "signature-key", "@query"],
            vec!["@method", "@authority", "@path", "@signature-params"],
            vec!["@method", "@method", "@path", "signature-key"],
            vec!["@METHOD", "@authority", "@path", "signature-key"],
        ] {
            // Sign a valid base, then swap in the bad component list: the
            // component gate fires before the signature is ever checked.
            let mut request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                NOW,
                Some("EdDSA"),
            );
            request.signature_input = input("sig1", &covered, NOW, Some("EdDSA"));
            assert_eq!(
                verify(&fixture, &request, NOW).await,
                Err(AauthVerifyError::InvalidInput),
                "{covered:?}"
            );
        }
        assert_eq!(
            AauthVerifyError::InvalidInput.header_value(),
            r#"error="invalid_input", required_input=("@method" "@authority" "@path" "signature-key")"#
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn missing_headers_are_invalid_request() {
        let headers = HeaderMap::new();
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );
        // Repeated Signature-Input values merge into two labels.
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        headers.append(
            "signature-input",
            "sig1=(\"@method\");created=1".parse().unwrap(),
        );
        headers.append(
            "signature-input",
            "sig2=(\"@method\");created=1".parse().unwrap(),
        );
        headers.insert("signature", "sig1=:abc:".parse().unwrap());
        let request = extract_signed_request("GET", "/resource", &headers).expect("parts");
        let fixture = fixture().await;
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidRequest)
        );
        fixture.close().await;

        // Never discard a malformed member while accepting a valid sibling.
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        headers.insert(
            "signature-input",
            "sig1=(\"@method\");created=1".parse().unwrap(),
        );
        headers.insert("signature", "sig1=:abc:".parse().unwrap());
        headers.append(
            "signature-input",
            HeaderValue::from_bytes(&[0xff]).expect("opaque header value"),
        );
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );

        // Optional means absent is allowed for GET; a malformed present value
        // must not be swallowed as if the header were absent.
        headers.remove("signature-input");
        headers.insert(
            "signature-input",
            "sig1=(\"@method\");created=1".parse().unwrap(),
        );
        headers.insert(
            "content-digest",
            HeaderValue::from_bytes(&[0xff]).expect("opaque header value"),
        );
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );
    }

    #[tokio::test]
    async fn private_presented_key_is_invalid_key() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // The presented hwk carries private material; the signature itself is
        // genuinely from the enrolled key, so only the key gate can fire.
        let mut presented = public_jwk.clone();
        presented.as_object_mut().expect("object").insert(
            "d".into(),
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
        let signed = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        let request = AauthSignedRequest {
            signature_key: hwk(&presented),
            ..signed
        };
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn rsa_key_is_unsupported_algorithm() {
        let fixture = fixture().await;
        let rsa = serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
        });
        enroll(
            &fixture,
            "aauth:rsa@example.com",
            rsa.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let mut request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &rsa,
            |_| vec![0u8; 64],
            "sig1",
            &components(),
            NOW,
            None,
        );
        // Even with a well-formed RSA enrollment behind it, the profile
        // rejects the key type before touching the signature.
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::UnsupportedAlgorithm)
        );
        assert_eq!(
            AauthVerifyError::UnsupportedAlgorithm.header_value(),
            r#"error="unsupported_algorithm", supported_algorithms=("EdDSA" "ES256")"#
        );
        // Non-hwk schemes never reach algorithm selection.
        request.signature_key = "keyid=rsa-1".into();
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn algorithm_disagreements() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // Unknown `alg` parameter names an unsupported algorithm.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("RS256"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::UnsupportedAlgorithm)
        );
        // Supported but wrong `alg` parameter disagrees with the key.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("ES256"),
        );
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        // A JWK `alg` that disagrees with the key type is an invalid key.
        let mut mismatched = public_jwk.clone();
        mismatched
            .as_object_mut()
            .expect("object")
            .insert("alg".into(), serde_json::json!("ES256"));
        let signed = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            None,
        );
        let request = AauthSignedRequest {
            signature_key: hwk(&mismatched),
            ..signed
        };
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn malformed_inputs_are_invalid_request() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let template = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        // Two labels, missing created, non-integer created, bad signature
        // shape, and a signature for another label all fail before crypto.
        let cases = [
            (
                "sig1=(\"@method\");created=1, sig2=(\"@method\");created=1".to_owned(),
                template.signature.clone(),
            ),
            (
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\")".to_owned(),
                template.signature.clone(),
            ),
            (
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=yesterday"
                    .to_owned(),
                template.signature.clone(),
            ),
            (
                template.signature_input.clone(),
                "sig1=not-base64!!".to_owned(),
            ),
            (template.signature_input.clone(), sig("other", &[0u8; 64])),
        ];
        for (signature_input, signature) in cases {
            let request = AauthSignedRequest {
                signature_input: signature_input.clone(),
                signature,
                ..template.clone()
            };
            assert_eq!(
                verify(&fixture, &request, NOW).await,
                Err(AauthVerifyError::InvalidRequest),
                "{request:?}"
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn denial_responses_carry_only_the_code() {
        for error in [
            AauthVerifyError::InvalidRequest,
            AauthVerifyError::InvalidInput,
            AauthVerifyError::InvalidSignature,
            AauthVerifyError::UnsupportedAlgorithm,
            AauthVerifyError::InvalidKey,
            AauthVerifyError::UnknownKey,
        ] {
            let response = error.denial_response();
            assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
            let header = response
                .headers()
                .get("aauth-error")
                .expect("aauth-error")
                .to_str()
                .expect("ascii")
                .to_owned();
            assert!(
                header.contains(&format!("error=\"{}\"", error.code())),
                "{header}"
            );
            let body = http_body_util::BodyExt::collect(response.into_body())
                .await
                .expect("body")
                .to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(json, serde_json::json!({ "error": error.code() }));
        }
    }
}

#[cfg(test)]
mod person_token_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::super::*;
    use super::signing_support::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt as _;
    use qid_core::models::{AuditEvent, Session, User};
    use qid_storage::SqlRepository;
    use qid_storage::prelude::*;
    use tower::ServiceExt as _;

    const REALM: &str = "r";
    const OWNER: &str = "owner";
    const OTHER: &str = "other";
    const AGENT: &str = "aauth:alice@example.com";
    const AGENT_TWO: &str = "aauth:bob@example.com";
    const RESOURCE: &str = "https://api.example.com";
    const COOKIE_NAME: &str = "qid-pt-session";
    const OWNER_SESSION: &str = "sid-owner";
    const OTHER_SESSION: &str = "sid-other";

    struct ConsentFixture {
        state: Arc<SharedState<SqlRepository>>,
        app: axum::Router,
        public_jwk: serde_json::Value,
        private_pem: String,
        dir: TestDirectory,
    }

    impl ConsentFixture {
        async fn close(self) {
            drop(self.app);
            // If a handler still owns state or the repository, leave cleanup to Drop.
            if let Some(state) = Arc::into_inner(self.state)
                && let Some(repo) = Arc::into_inner(state.repo)
            {
                repo.close().await;
                self.dir.remove_now();
            } else {
                eprintln!("warning: AAuth fixture still shared at teardown");
            }
        }
    }

    fn enrollment_audit(id: &str) -> AuditEvent {
        AuditEvent {
            id: id.into(),
            realm_id: Some(REALM.into()),
            actor: "admin".into(),
            action: "aauth.agent_enrollment.put".into(),
            target_type: "user".into(),
            target_id: OWNER.into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: qid_core::util::now_seconds(),
            previous_hash: None,
            event_hash: None,
        }
    }

    /// Subject secret bytes backing person-token `sub` derivation in tests.
    /// Kept at 32 bytes (the loader minimum) and shared by every fixture
    /// that exercises issuance, so the expected `sub` is reproducible.
    const SUBJECT_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    async fn fixture() -> ConsentFixture {
        build_fixture(true).await
    }

    async fn fixture_without_secret() -> ConsentFixture {
        build_fixture(false).await
    }

    async fn build_fixture(with_secret: bool) -> ConsentFixture {
        let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(
            qid_crypto::LocalSigner::from_secret("test", b"test-secret-for-tests"),
        );
        build_fixture_with_signer(with_secret, signer, serde_json::json!({"keys": []})).await
    }

    /// Issuing fixture whose Person Server signer is ES256 with the matching
    /// public JWKS advertised, so the routed end-to-end test can verify the
    /// issued person token externally against `/.well-known/jwks.json` only.
    async fn es256_issuing_fixture() -> ConsentFixture {
        let generated = qid_crypto::jwk::generate_es256("test-ps-es256").expect("ps signing key");
        let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("test-ps-es256", generated.private_pem.as_bytes())
                .expect("ps signer"),
        );
        let jwks = serde_json::json!({"keys": [serde_json::to_value(&generated.public_jwk).expect("ps jwk")]});
        build_fixture_with_signer(true, signer, jwks).await
    }

    async fn build_fixture_with_signer(
        with_secret: bool,
        signer: Arc<dyn qid_core::jwt::Signer>,
        jwks: serde_json::Value,
    ) -> ConsentFixture {
        let mut config = qid_core::test_helpers::test_config();
        config.realms[0].id = REALM.to_string();
        config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
        config.realms[0].sessions.browser.cookie_name = COOKIE_NAME.to_string();

        let dir = TestDirectory::new();
        if with_secret {
            let secret_path = dir.0.join("ps-subject.bin");
            std::fs::write(&secret_path, SUBJECT_SECRET).expect("subject secret");
            config.realms[0].protocols.aauth.subject_secret_file =
                Some(secret_path.to_string_lossy().into_owned());
        }
        let repo = dir.repository().await;
        repo.create_realm(
            &"tenant".into(),
            &REALM.into(),
            "https://id.example.com",
            None,
        )
        .await
        .expect("realm");
        for user in [OWNER, OTHER] {
            repo.create_user(&User {
                id: user.into(),
                realm_id: REALM.into(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .expect("user");
        }
        let now = qid_core::util::now_seconds();
        for (id, user) in [(OWNER_SESSION, OWNER), (OTHER_SESSION, OTHER)] {
            repo.create_session(&Session {
                id: id.into(),
                realm_id: REALM.into(),
                user_id: user.into(),
                auth_time: now,
                acr: None,
                amr: vec!["pwd".into()],
                idle_expires_at: now + 3600,
                absolute_expires_at: now + 3600,
                revoked: false,
                created_at: now,
                cnf: None,
            })
            .await
            .expect("session");
        }
        let (public_jwk, private_pem) = ed_keys();
        repo.put_aauth_agent_enrollment(
            &qid_core::aauth::AgentEnrollment {
                realm_id: REALM.into(),
                person_server_issuer: ISSUER.into(),
                agent_id: AGENT.into(),
                user_id: OWNER.into(),
                public_key_jwk: public_jwk.clone(),
                created_at_epoch_seconds: now - 3600,
                expires_at_epoch_seconds: now + 3600,
                revoked_at_epoch_seconds: None,
            },
            &enrollment_audit("enroll"),
        )
        .await
        .expect("enroll");
        let repo = Arc::new(repo);
        let state = Arc::new(
            SharedState::new(config, Arc::clone(&repo), signer, jwks).expect("shared state"),
        );
        let app = routes::<SqlRepository>().with_state(Arc::clone(&state));
        ConsentFixture {
            state,
            app,
            public_jwk,
            private_pem,
            dir,
        }
    }

    async fn enroll_second_agent(fixture: &ConsentFixture) -> (serde_json::Value, String) {
        let (public_jwk, private_pem) = ed_keys();
        let now = qid_core::util::now_seconds();
        fixture
            .state
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: REALM.into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: AGENT_TWO.into(),
                    user_id: OWNER.into(),
                    public_key_jwk: public_jwk.clone(),
                    created_at_epoch_seconds: now - 3600,
                    expires_at_epoch_seconds: now + 3600,
                    revoked_at_epoch_seconds: None,
                },
                &enrollment_audit("enroll-two"),
            )
            .await
            .expect("enroll second agent");
        (public_jwk, private_pem)
    }

    fn signed_headers(
        method: &str,
        path: &str,
        public_jwk: &serde_json::Value,
        private_pem: &str,
        created: u64,
        label: &str,
    ) -> HeaderMap {
        let signed = signed_request(
            method,
            "ps.example.com",
            path,
            public_jwk,
            |base| ed_sign(private_pem, base),
            label,
            &components(),
            created,
            Some("EdDSA"),
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert(
            "signature-key",
            signed.signature_key.parse().expect("signature-key"),
        );
        headers.insert(
            "signature-input",
            signed.signature_input.parse().expect("signature-input"),
        );
        headers.insert("signature", signed.signature.parse().expect("signature"));
        headers
    }

    fn signed_post_headers(
        public_jwk: &serde_json::Value,
        private_pem: &str,
        created: u64,
        label: &str,
        body: &serde_json::Value,
    ) -> HeaderMap {
        let body_bytes = serde_json::to_vec(body).expect("json body");
        let digest = content_digest_value(&body_bytes);
        let key = hwk(public_jwk);
        let comps = post_components();
        let signature_input = input(label, &comps, created, Some("EdDSA"));
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(
            "POST",
            "ps.example.com",
            PERSON_TOKEN_PATH,
            &key,
            &digest,
            &params_text,
            &comps,
        );
        let signature = sig(label, &ed_sign(private_pem, &base));
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert("signature-key", key.parse().expect("signature-key"));
        headers.insert(
            "signature-input",
            signature_input.parse().expect("signature-input"),
        );
        headers.insert("signature", signature.parse().expect("signature"));
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        headers
    }

    fn with_session(mut headers: HeaderMap, session_id: &str) -> HeaderMap {
        headers.insert(
            "cookie",
            format!("{COOKIE_NAME}={session_id}")
                .parse()
                .expect("cookie"),
        );
        headers
    }

    async fn send(
        app: axum::Router,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        let request = builder
            .body(body.map_or_else(Body::empty, |json| {
                Body::from(serde_json::to_vec(&json).expect("json body"))
            }))
            .expect("request");
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let response_headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json response")
        };
        (status, response_headers, json)
    }

    async fn send_raw(
        app: axum::Router,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        bytes: Vec<u8>,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        let request = builder.body(Body::from(bytes)).expect("request");
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let response_headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json response")
        };
        (status, response_headers, json)
    }

    fn requirement_code(headers: &HeaderMap) -> String {
        let value = headers
            .get("aauth-requirement")
            .expect("aauth-requirement")
            .to_str()
            .expect("ascii");
        let start = value.find("code=\"").expect("code param") + 6;
        let rest = &value[start..];
        let end = rest.find('"').expect("code end");
        rest[..end].to_owned()
    }

    fn pending_location_id(headers: &HeaderMap) -> String {
        headers
            .get("location")
            .expect("location")
            .to_str()
            .expect("ascii")
            .strip_prefix("/person-token/pending/")
            .expect("pending location")
            .to_owned()
    }

    async fn open_interaction(
        fixture: &ConsentFixture,
        created: u64,
        label: &str,
        body: serde_json::Value,
    ) -> (String, String) {
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
            &body,
        );
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_eq!(
            headers
                .get("retry-after")
                .expect("retry")
                .to_str()
                .expect("ascii"),
            "5"
        );
        (pending_location_id(&headers), requirement_code(&headers))
    }

    fn realm_id() -> qid_core::tenant::RealmId {
        qid_core::tenant::RealmId::from(REALM)
    }

    /// Approve the interaction behind `code` as the bound owner session.
    async fn approve_code(fixture: &ConsentFixture, code: &str) -> serde_json::Value {
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({ "code": code, "decision": "approve" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        json
    }

    /// Check a person-token issuance response end to end: `200` JSON shape,
    /// `no-store`, exact JWT claim set, directed `sub`, bound `cnf.jwk`,
    /// the 1h/enrollment/grant expiry bound, and a valid test-signer
    /// signature. The HS256 fixture signer verifies directly.
    fn assert_person_token(
        fixture: &ConsentFixture,
        json: &serde_json::Value,
        grant: &qid_core::aauth::PersonTokenConsentGrant,
        enrollment_expires_at: u64,
    ) {
        let token = json
            .get("person_token")
            .and_then(|value| value.as_str())
            .expect("person_token");
        let expires_in = json
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .expect("expires_in");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWT");
        let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
        assert_eq!(
            header.get("typ").and_then(|value| value.as_str()),
            Some("aa-person+jwt")
        );
        let alg = header
            .get("alg")
            .and_then(|value| value.as_str())
            .expect("alg");
        assert_ne!(alg, "none");
        let payload = qid_core::jwt::decode_jwt_json_part(parts[1]).expect("payload JSON");
        let object = payload.as_object().expect("payload object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["aud", "cnf", "dwk", "exp", "iat", "iss", "jti", "sub"],
            "no scope/account or extra authority claims, got {payload}"
        );
        assert_eq!(
            payload.get("iss").and_then(|value| value.as_str()),
            Some(ISSUER)
        );
        assert_eq!(
            payload.get("dwk").and_then(|value| value.as_str()),
            Some("aauth-person.json")
        );
        assert_eq!(
            payload.get("aud").and_then(|value| value.as_str()),
            Some(RESOURCE)
        );
        let expected_sub =
            qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
                .expect("directed sub");
        assert_eq!(
            payload.get("sub").and_then(|value| value.as_str()),
            Some(expected_sub.as_str())
        );
        assert_eq!(
            payload.get("cnf"),
            Some(&serde_json::json!({ "jwk": fixture.public_jwk }))
        );
        assert!(
            payload["cnf"]["jwk"]
                .as_object()
                .is_some_and(|jwk| !jwk.contains_key("d")),
            "no private JWK member, got {}",
            payload["cnf"]
        );
        assert!(
            payload
                .get("jti")
                .and_then(|value| value.as_str())
                .is_some()
        );
        let iat = payload
            .get("iat")
            .and_then(|value| value.as_u64())
            .expect("iat");
        let exp = payload
            .get("exp")
            .and_then(|value| value.as_u64())
            .expect("exp");
        assert!(exp <= iat + 3600, "token lives at most one hour");
        assert_eq!(
            exp,
            iat.saturating_add(3600)
                .min(enrollment_expires_at)
                .min(grant.expires_at),
            "token never outlives the enrollment or the grant"
        );
        assert_eq!(expires_in, exp - iat);
        let decoded = fixture
            .state
            .signer
            .decode_signature_only(token)
            .expect("test signer verifies the token");
        assert_eq!(decoded.claims.sub.as_deref(), Some(expected_sub.as_str()));
        assert_eq!(decoded.claims.iss.as_deref(), Some(ISSUER));
    }

    /// Re-enroll the fixture agent key with a new expiry (same agent, user
    /// and JWK), so issuance bounds can be probed without touching the
    /// already-recorded grant.
    async fn reenroll_with_expiry(fixture: &ConsentFixture, expires_at: u64) {
        let stored = fixture
            .state
            .repo
            .aauth_agent_enrollment_by_thumbprint(
                &realm_id(),
                ISSUER,
                &qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint"),
            )
            .await
            .expect("enrollment lookup")
            .expect("enrollment");
        fixture
            .state
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    expires_at_epoch_seconds: expires_at,
                    ..stored
                },
                &enrollment_audit(&format!("reenroll-{expires_at}")),
            )
            .await
            .expect("re-enroll");
    }

    /// Open an interaction, approve it, and return the recorded grant.
    async fn approve_fixture_grant(
        fixture: &ConsentFixture,
        now: u64,
        label: &str,
    ) -> qid_core::aauth::PersonTokenConsentGrant {
        let (_, code) = open_interaction(
            fixture,
            now,
            label,
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        approve_code(fixture, &code).await;
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                RESOURCE,
                now + 1,
            )
            .await
            .expect("grant lookup")
            .expect("active grant")
    }

    /// Signed active-grant `POST /person-token`. The caller supplies
    /// `created`: it must differ from the interaction-opening request's
    /// `created` (the signature label itself is not part of the signed
    /// base, so the same body and `created` would replay).
    async fn post_with_grant(
        fixture: &ConsentFixture,
        created: u64,
        label: &str,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                created,
                label,
                &body,
            ),
            Some(body),
        )
        .await
    }

    #[tokio::test]
    async fn signed_post_without_grant_opens_interaction() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
                "justification": "demo",
            }),
        )
        .await;
        let stored = fixture
            .state
            .repo
            .aauth_person_token_interaction_by_id(&realm_id(), ISSUER, &id)
            .await
            .expect("lookup")
            .expect("stored interaction");
        assert_eq!(stored.agent_id, AGENT);
        assert_eq!(stored.user_id, OWNER);
        assert_eq!(stored.resource, RESOURCE);
        // The stored hash must never equal the raw code in either form.
        assert_ne!(stored.code_hash, code);
        assert_ne!(stored.code_hash, code.replace('-', ""));
        assert_eq!(stored.expires_at - stored.created_at, 600);
        fixture.close().await;
    }

    #[tokio::test]
    async fn failed_body_digest_does_not_consume_replay() {
        // Wrong-body capture with valid headers must be rejected on the
        // digest check without recording the replay entry, so the genuine
        // request with the same headers still verifies once and only its
        // immediate repeat is rejected as a replay.
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let body_bytes = serde_json::to_vec(&body).expect("json body");
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "digest-defer",
            &body,
        );
        let wrong = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
            "justification": "wrong-body",
        });
        let wrong_bytes = serde_json::to_vec(&wrong).expect("json body");
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers.clone(),
            wrong_bytes,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
        // Genuine body with the same captured headers is accepted (a pending
        // interaction is opened) because the failed attempt consumed nothing.
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers.clone(),
            body_bytes.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        // Immediate repeat of the genuine request replays.
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            body_bytes,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
        fixture.close().await;
    }

    #[tokio::test]
    async fn interaction_lookup_needs_session_and_binding() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (_, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let uri = format!("{PERSON_TOKEN_INTERACTION_PATH}?code={code}");
        // Unknown host never reaches the session check.
        let bare = HeaderMap::new();
        let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, bare, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) =
            send(fixture.app.clone(), Method::GET, &uri, host.clone(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

        // Wrong user.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &uri,
            with_session(host.clone(), OTHER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");

        // Bound session, with separator/case folding.
        let folded = code.replace('-', " ").to_lowercase();
        let folded_uri = format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            folded.replace(' ', "%20")
        );
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::GET,
            &folded_uri,
            with_session(host, OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "pending");
        assert_eq!(json["agent_id"], AGENT);
        assert_eq!(json["resource"], RESOURCE);
        assert!(
            json.get("interaction_id")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(json.get("code_hash").is_none());
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn deny_flow_polls_denied_and_rejects_reuse() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        // A mismatched session cannot decide.
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OTHER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Deny as the bound user.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "deny"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "denied");

        // The agent poll observes the denial.
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 1,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["error"], "denied");
        assert_eq!(json["status"], "denied");

        // Reusing the code is gone.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");
        fixture.close().await;
    }

    #[tokio::test]
    async fn approve_flow_grants_consent_and_issues_person_token() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction", "token"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        assert!(
            json.get("grant_expires_at")
                .and_then(|v| v.as_u64())
                .is_some()
        );

        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        let grant = fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                RESOURCE,
                now + 2,
            )
            .await
            .expect("grant lookup")
            .expect("active grant");
        assert!(grant.is_active_at(now + 2));

        // The agent poll observes approval without any token.
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 3,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        assert!(json.get("token").is_none());

        // The owner's own grants list the consent.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_TOKEN_CONSENTS_PATH,
            with_session(host.clone(), OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let consents = json["consents"].as_array().expect("consents");
        assert_eq!(consents.len(), 1);
        assert_eq!(consents[0]["agent_id"], AGENT);
        assert_eq!(consents[0]["active"], true);

        // With an active grant the agent is issued a person token, not a new
        // interaction.
        let again_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 4,
                "again",
                &again_body,
            ),
            Some(again_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(
            &fixture,
            &json,
            &grant,
            fixture
                .state
                .repo
                .aauth_agent_enrollment_by_thumbprint(&realm_id(), ISSUER, &thumbprint)
                .await
                .expect("enrollment lookup")
                .expect("enrollment")
                .expires_at_epoch_seconds,
        );

        // Reusing the code is gone.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        fixture.close().await;
    }

    #[tokio::test]
    async fn post_validates_body_host_and_signature() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let sign = |label: &str, created: u64, body: serde_json::Value| {
            let headers = signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                created,
                label,
                &body,
            );
            send(
                fixture.app.clone(),
                Method::POST,
                PERSON_TOKEN_PATH,
                headers,
                Some(body),
            )
        };

        // Unknown host.
        let mut foreign = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "foreign",
        );
        foreign.insert("host", HeaderValue::from_static("other.example.com"));
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            foreign,
            Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Unsigned.
        let mut bare = HeaderMap::new();
        bare.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            bare,
            Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

        // Missing capabilities and capabilities without interaction.
        for (index, (label, body)) in [
            ("no-caps", serde_json::json!({"resource": RESOURCE})),
            (
                "other-caps",
                serde_json::json!({"resource": RESOURCE, "capabilities": ["token"]}),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            // Distinct `created` values: identical signatures would replay.
            let (status, _, json) = sign(label, now + 10 + index as u64, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
            assert_eq!(json["error"], "user_unreachable");
        }

        // Invalid resource and malformed bodies.
        for (index, (label, body)) in [
            ("bad-origin", serde_json::json!({"resource": "not-an-origin", "capabilities": ["interaction"]})),
            ("http-origin", serde_json::json!({"resource": "http://api.example.com", "capabilities": ["interaction"]})),
            ("unknown-field", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "extra": 1})),
            ("subagent", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "subagent_token": "x"})),
            ("bad-caps", serde_json::json!({"resource": RESOURCE, "capabilities": "interaction"})),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _, json) = sign(label, now + 20 + index as u64, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["error"], "invalid_request");
        }

        // Bad decision shape and unknown code on the decision endpoint.
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "maybe"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");
        fixture.close().await;
    }

    #[tokio::test]
    async fn expired_interaction_reports_expired() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (grouped, normalized) = generate_interaction_code();
        let _ = grouped;
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        fixture
            .state
            .repo
            .put_aauth_person_token_interaction(&qid_core::aauth::PersonTokenInteraction {
                id: ulid::Ulid::new().to_string(),
                code_hash: interaction_code_hash(&normalized),
                realm_id: REALM.into(),
                person_server_issuer: ISSUER.into(),
                agent_id: AGENT.into(),
                agent_key_thumbprint: thumbprint,
                user_id: OWNER.into(),
                resource: "https://expired.example.com".into(),
                status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
                created_at: now - 700,
                expires_at: now - 100,
                decided_at: None,
            })
            .await
            .expect("store expired interaction");
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let uri = format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            grouped.replace('-', "%2D")
        );
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &uri,
            with_session(host.clone(), OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{json}");
        assert_eq!(json["error"], "expired");

        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": grouped, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["error"], "interaction_unavailable");
        fixture.close().await;
    }

    #[tokio::test]
    async fn revoke_own_consent_then_agent_gets_new_interaction() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (_, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        let revoke = serde_json::json!({
            "agent_id": AGENT,
            "agent_key_thumbprint": thumbprint,
            "resource": RESOURCE,
        });
        // Unknown grant.
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            with_session(host.clone(), OTHER_SESSION),
            Some(serde_json::json!({
                "agent_id": AGENT,
                "agent_key_thumbprint": thumbprint,
                "resource": RESOURCE,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(revoke),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["revoked"], true);

        // The revoked grant no longer blocks the agent: a new interaction opens.
        let reopen_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let (status, headers, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 5,
                "reopen",
                &reopen_body,
            ),
            Some(reopen_body),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(headers.get("aauth-requirement").is_some());
        fixture.close().await;
    }

    #[tokio::test]
    async fn tampered_body_after_signing_is_rejected_without_effect() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let signed_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "tampered",
            &signed_body,
        );
        // Same headers (digest of the signed body) but altered bytes on the wire.
        let tampered = serde_json::json!({
            "resource": "https://evil.example.com",
            "capabilities": ["interaction"],
        });
        let (status, response_headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(tampered),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
        assert!(response_headers.get("location").is_none());
        assert!(response_headers.get("aauth-requirement").is_none());
        // No grant was created for either resource.
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        for resource in [RESOURCE, "https://evil.example.com"] {
            let grant = fixture
                .state
                .repo
                .aauth_person_token_consent_grant(
                    &realm_id(),
                    ISSUER,
                    AGENT,
                    &thumbprint,
                    OWNER,
                    resource,
                    now + 1,
                )
                .await
                .expect("grant lookup");
            assert!(grant.is_none(), "{resource}");
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn missing_digest_header_or_component_is_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        // No digest header and a four-component signature: the POST verifier
        // fails before parsing or storing.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_headers(
                "POST",
                PERSON_TOKEN_PATH,
                &fixture.public_jwk,
                &fixture.private_pem,
                now,
                "no-digest",
            ),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_request");

        // A second missing-header attempt with a fresh label keeps the replay
        // guard out of the way; the header-present-but-uncovered shape is
        // covered by `uncovered_digest_header_is_rejected`.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_headers(
                "POST",
                PERSON_TOKEN_PATH,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 1,
                "no-digest-component",
            ),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_request");
        fixture.close().await;
    }

    #[tokio::test]
    async fn uncovered_digest_header_is_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        // Digest header is present but the four-component signature does not
        // cover it: the component set is wrong.
        let mut headers = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "uncovered",
        );
        let digest = content_digest_value(&serde_json::to_vec(&body).expect("json body"));
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_input");
        fixture.close().await;
    }

    #[tokio::test]
    async fn duplicate_body_members_stay_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let raw = format!(
            "{{\"resource\":\"{RESOURCE}\",\"resource\":\"https://evil.example.com\",\"capabilities\":[\"interaction\"]}}"
        )
        .into_bytes();
        let digest = content_digest_value(&raw);
        let key = hwk(&fixture.public_jwk);
        let comps = post_components();
        let signature_input = input("dup", &comps, now, Some("EdDSA"));
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(
            "POST",
            "ps.example.com",
            PERSON_TOKEN_PATH,
            &key,
            &digest,
            &params_text,
            &comps,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert("signature-key", key.parse().expect("signature-key"));
        headers.insert(
            "signature-input",
            signature_input.parse().expect("signature-input"),
        );
        headers.insert(
            "signature",
            sig("dup", &ed_sign(&fixture.private_pem, &base))
                .parse()
                .expect("signature"),
        );
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            raw,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["error"], "invalid_request");
        fixture.close().await;
    }

    #[tokio::test]
    async fn active_grant_issuance_is_bounded_by_enrollment_expiry() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "bound-enrollment").await;
        // Shorten the enrollment below the grant expiry: the token must stop
        // at the enrollment, not the grant.
        let short = qid_core::util::now_seconds() + 900;
        assert!(
            short < grant.expires_at,
            "fixture must allow the enrollment bound"
        );
        reenroll_with_expiry(&fixture, short).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, short);
        fixture.close().await;
    }

    #[tokio::test]
    async fn active_grant_issuance_is_bounded_by_grant_expiry() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "bound-grant").await;
        // Extend the enrollment past the grant expiry: the token must stop
        // at the grant, not the enrollment.
        let long = qid_core::util::now_seconds() + 7200;
        assert!(
            grant.expires_at < long,
            "fixture must allow the grant bound"
        );
        reenroll_with_expiry(&fixture, long).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, long);
        fixture.close().await;
    }

    #[tokio::test]
    async fn issuance_without_subject_secret_is_unsupported_and_hidden() {
        let fixture = fixture_without_secret().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "no-secret").await;
        assert!(grant.is_active_at(now + 1));
        // Discovery omits the endpoint when no subject secret is configured.
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["issuer"], ISSUER);
        assert_eq!(
            json["jwks_uri"],
            format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
        );
        assert!(
            json.get("person_token_endpoint").is_none(),
            "endpoint must stay hidden without a subject secret, got {json}"
        );
        // The active grant then fails closed instead of issuing.
        let (status, _, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{json}");
        assert_eq!(json["error"], "unsupported");
        assert!(json.get("person_token").is_none());
        fixture.close().await;
    }

    #[tokio::test]
    async fn metadata_advertises_person_token_endpoint_when_operational() {
        let fixture = fixture().await;
        let mut host = HeaderMap::new();
        host.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["issuer"], ISSUER);
        assert_eq!(
            json["jwks_uri"],
            format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
        );
        assert_eq!(
            json["person_token_endpoint"],
            format!("{ISSUER}{PERSON_TOKEN_PATH}")
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn end_to_end_token_verifies_externally_against_advertised_jwks() {
        use jsonwebtoken::{Algorithm, DecodingKey, Validation};

        // ES256 issuing fixture: the resource side sees only the advertised
        // JWKS, never the signer itself.
        let fixture = es256_issuing_fixture().await;
        let now = qid_core::util::now_seconds();

        // Routed enroll(seed)->signed POST 202: the fixture enrolls the agent,
        // so the signed request opens a consent interaction.
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction", "token"],
            }),
        )
        .await;

        // Browser approve, then the signed agent poll observes the approval.
        approve_code(&fixture, &code).await;
        let poll = format!("/person-token/pending/{id}");
        let (status, _, poll_json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 3,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{poll_json}");
        assert_eq!(poll_json["status"], "approved");

        // Routed metadata advertises the person-token endpoint while the
        // fixture is operational (subject secret plus a real signer).
        let mut host = HeaderMap::new();
        host.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, metadata) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert_eq!(
            metadata["person_token_endpoint"],
            format!("{ISSUER}{PERSON_TOKEN_PATH}")
        );

        // Signed POST again with the now-active grant: 200 with the token.
        let (status, headers, json) = post_with_grant(&fixture, now + 4, "again").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        let token = json
            .get("person_token")
            .and_then(|value| value.as_str())
            .expect("person_token");
        let expires_in = json
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .expect("expires_in");

        // External resource-side verification uses only the advertised JWKS
        // fetched through the router on the Person Server host.
        let (status, _, advertised_jwks) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_JWKS_PATH,
            host,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{advertised_jwks}");
        let keys = advertised_jwks
            .get("keys")
            .and_then(|value| value.as_array())
            .expect("jwks keys");

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWT");
        let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
        assert_eq!(
            header.get("typ").and_then(|value| value.as_str()),
            Some("aa-person+jwt")
        );
        assert_eq!(
            header.get("alg").and_then(|value| value.as_str()),
            Some("ES256")
        );
        let kid = header
            .get("kid")
            .and_then(|value| value.as_str())
            .expect("kid");
        let signing_key = keys
            .iter()
            .find(|key| key.get("kid").and_then(|value| value.as_str()) == Some(kid))
            .expect("advertised signing key");
        let decoding = DecodingKey::from_ec_components(
            signing_key
                .get("x")
                .and_then(|value| value.as_str())
                .expect("x"),
            signing_key
                .get("y")
                .and_then(|value| value.as_str())
                .expect("y"),
        )
        .expect("advertised EC key");
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_audience(&[RESOURCE]);
        validation.set_issuer(&[ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        let verified = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
            .expect("external signature verification");
        let claims = verified.claims.as_object().expect("claims object");
        let mut names: Vec<&str> = claims.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["aud", "cnf", "dwk", "exp", "iat", "iss", "jti", "sub"],
            "no scope/account or extra authority claims, got {}",
            verified.claims
        );
        assert_eq!(
            claims.get("iss").and_then(|value| value.as_str()),
            Some(ISSUER)
        );
        assert_eq!(
            claims.get("aud").and_then(|value| value.as_str()),
            Some(RESOURCE)
        );
        let expected_sub =
            qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
                .expect("directed sub");
        assert_eq!(
            claims.get("sub").and_then(|value| value.as_str()),
            Some(expected_sub.as_str())
        );
        assert_eq!(
            claims.get("dwk").and_then(|value| value.as_str()),
            Some("aauth-person.json")
        );
        let enrolled_thumbprint =
            qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("enrolled thumbprint");
        assert_eq!(
            qid_core::aauth::jwk_thumbprint(&claims["cnf"]["jwk"]),
            Some(enrolled_thumbprint)
        );
        let iat = claims
            .get("iat")
            .and_then(|value| value.as_u64())
            .expect("iat");
        let exp = claims
            .get("exp")
            .and_then(|value| value.as_u64())
            .expect("exp");
        assert!(exp > now, "token must not already be expired");
        assert!(exp <= iat + 3600, "token lives at most one hour");
        assert_eq!(expires_in, exp - iat);

        // Negatives: a tampered signature fails, and the token does not
        // validate for a different resource audience.
        let mut tampered = token.to_owned();
        let last = tampered.pop().expect("signature");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(
            jsonwebtoken::decode::<serde_json::Value>(&tampered, &decoding, &validation).is_err(),
            "tampered signature must not verify"
        );
        let mut wrong_audience = Validation::new(Algorithm::ES256);
        wrong_audience.set_audience(&["https://other.example.com"]);
        wrong_audience.set_issuer(&[ISSUER]);
        assert!(
            jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &wrong_audience).is_err(),
            "wrong audience must not validate"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn wrong_agent_poll_is_not_found() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, _) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let (other_jwk, other_private) = enroll_second_agent(&fixture).await;
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers("GET", &poll, &other_jwk, &other_private, now + 1, "poll"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        fixture.close().await;
    }
}
