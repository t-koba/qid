use super::{
    AcceptedNegotiate, KerberosAcceptError, KerberosIdentity, KerberosKeytab,
    accept_negotiate_token, accept_with_options, authorize_context, build_accept_options,
};
use krb5::{
    Keytab,
    acceptor::{DEFAULT_CLOCK_SKEW_SECS, EncType, ServiceKey},
};
use qid_core::cache::MemoryCache;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const TEST_KEY: [u8; 16] = [0xa5; 16];
const SERVICE: &str = "HTTP/acceptor.qid.test@QID.MIT.TEST";
const REALM: &str = "QID.MIT.TEST";

/// Removes its synthetic keytab even if an assertion fails.
struct KeytabFile(PathBuf);

impl KeytabFile {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "qid-kerberos-acceptor-{}.keytab",
            ulid::Ulid::new()
        ));
        let mut keytab = Keytab::new();
        keytab.add(ServiceKey::new(
            "HTTP/acceptor.qid.test",
            REALM,
            1,
            EncType::AES128CtsHmacSha196,
            TEST_KEY.to_vec(),
        ));
        fs::write(&path, keytab.to_bytes()).unwrap_or_else(|_| panic!("write synthetic keytab"));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for KeytabFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn cache() -> Arc<MemoryCache> {
    Arc::new(MemoryCache::new())
}

fn assert_clean(text: &str, path: &Path) {
    let hex_key = TEST_KEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert!(!text.contains(&hex_key), "Debug/Display leaked key bytes");
    assert!(!text.contains("a5"), "Debug/Display leaked key bytes");
    assert!(
        !text.contains(path.to_string_lossy().as_ref()),
        "Debug/Display leaked a keytab path"
    );
}

#[test]
fn empty_and_garbage_tokens_are_rejected() {
    let keytab = KeytabFile::new();
    let empty = accept_negotiate_token(keytab.path(), 4096, SERVICE, REALM, cache(), &[]);
    assert_eq!(empty.err(), Some(KerberosAcceptError::TokenDecode));

    let garbage = accept_negotiate_token(
        keytab.path(),
        4096,
        SERVICE,
        REALM,
        cache(),
        b"not a negotiate token",
    );
    assert_eq!(garbage.err(), Some(KerberosAcceptError::NegotiationFailed));

    // The layered API used by the MIT fixture rejects through the very
    // same sequence without loading a keytab from a path again.
    let owner = KerberosKeytab::load(keytab.path(), u64::MAX).expect("load synthetic keytab");
    let direct = accept_with_options(&owner, SERVICE, REALM, build_accept_options(cache()), &[]);
    assert_eq!(direct.err(), Some(KerberosAcceptError::TokenDecode));
}

#[test]
fn accept_options_use_the_callers_cache_and_default_skew() {
    let options = build_accept_options(cache());
    assert_eq!(options.max_skew_secs, DEFAULT_CLOCK_SKEW_SECS);
    assert!(options.channel_bindings.is_none());
    assert!(options.replay_cache.is_some());
}

#[test]
fn accepted_negotiate_debug_never_exposes_key_bytes() {
    let keytab = KeytabFile::new();
    // The owner has neither Debug nor Clone; only the opaque accepted
    // value below can be formatted, and it holds no key material.
    let _owner = KerberosKeytab::load(keytab.path(), u64::MAX).expect("load synthetic keytab");
    // Key-shaped reply bytes prove that even a token-looking value is
    // never printed by the accepted value's Debug implementation.
    let accepted = AcceptedNegotiate {
        identity: KerberosIdentity {
            client_principal: "client@QID.MIT.TEST".to_owned(),
            client_realm: REALM.to_owned(),
            service_principal: SERVICE.to_owned(),
        },
        reply: Some(TEST_KEY.to_vec()),
    };
    let debug = format!("{accepted:?}");
    assert_clean(&debug, keytab.path());
    assert!(
        !debug.contains("165"),
        "opaque reply bytes leaked via Debug"
    );
    assert_clean(&format!("{:?}", accepted.identity), keytab.path());
}

#[test]
fn missing_keytab_is_reported_without_path_or_key_material() {
    let missing = std::env::temp_dir().join(format!(
        "qid-kerberos-acceptor-missing-{}",
        ulid::Ulid::new()
    ));
    let error = accept_negotiate_token(&missing, 4096, SERVICE, REALM, cache(), b"token")
        .err()
        .unwrap_or_else(|| panic!("missing keytab must be rejected"));
    assert_eq!(error, KerberosAcceptError::KeytabUnavailable);
    let display = error.to_string();
    assert_clean(&display, &missing);
    assert_clean(&format!("{error:?}"), &missing);
}

#[test]
fn debug_and_display_never_expose_key_bytes() {
    let keytab = KeytabFile::new();
    let error = accept_negotiate_token(
        keytab.path(),
        4096,
        SERVICE,
        REALM,
        cache(),
        b"not a negotiate token",
    )
    .err()
    .unwrap_or_else(|| panic!("garbage token must be rejected"));
    assert_clean(&error.to_string(), keytab.path());
    assert_clean(&format!("{error:?}"), keytab.path());

    for category in [
        KerberosAcceptError::KeytabUnavailable,
        KerberosAcceptError::KeytabMalformed,
        KerberosAcceptError::UnsupportedKeyType,
        KerberosAcceptError::TokenDecode,
        KerberosAcceptError::NegotiationFailed,
        KerberosAcceptError::AuthorizationMismatch,
    ] {
        assert_clean(&category.to_string(), keytab.path());
        assert_clean(&format!("{category:?}"), keytab.path());
    }

    let identity = KerberosIdentity {
        client_principal: "client@QID.MIT.TEST".to_owned(),
        client_realm: REALM.to_owned(),
        service_principal: SERVICE.to_owned(),
    };
    assert_clean(&format!("{identity:?}"), keytab.path());
}

#[test]
fn established_context_authorization_checks_service_and_realm() {
    // Establishing a real context needs a KDC-issued ticket, which the MIT
    // integration fixture owns. Local tests cover only the post-establishment
    // comparison: both names must match, and either mismatch is refused.
    assert!(authorize_context(SERVICE, REALM, SERVICE, REALM).is_ok());
    assert_eq!(
        authorize_context("HTTP/other.qid.test@QID.MIT.TEST", REALM, SERVICE, REALM),
        Err(KerberosAcceptError::AuthorizationMismatch)
    );
    assert_eq!(
        authorize_context(SERVICE, "OTHER.MIT.TEST", SERVICE, REALM),
        Err(KerberosAcceptError::AuthorizationMismatch)
    );
    assert_eq!(
        authorize_context(
            "HTTP/other.qid.test@OTHER.MIT.TEST",
            "OTHER.MIT.TEST",
            SERVICE,
            REALM
        ),
        Err(KerberosAcceptError::AuthorizationMismatch)
    );
}
