//! Cryptographic primitives for qid.
#![forbid(unsafe_code)]

pub mod aead;
#[cfg(feature = "aws-kms-signer")]
pub mod aws_kms;
pub mod hotp;
pub mod jwe;
pub mod jwk;
pub mod jwt;
pub mod kdf;
pub mod keyring;
pub mod keystore;
pub mod password;
pub mod totp;

pub use aead::{chacha20poly1305_decrypt, chacha20poly1305_encrypt};
pub use jwk::{Jwk, JwkSet};
pub use jwt::{LocalSigner, RemoteJwtSigner, TokenPair, remote_sign_jwt, remote_sign_jwt_with_x5c};
pub use kdf::hkdf_sha256;
pub use keyring::{HttpRemoteSignerTransport, Keyring};
pub use keystore::{
    EncryptedKeyFile, KeyProtector, PassphraseProtector, parse_encrypted_key,
    serialize_encrypted_key,
};
pub use password::{
    ARGON2ID_ALGORITHM, Argon2idParams, BCRYPT_ALGORITHM, ImportedPasswordRecord,
    LDAP_BIND_ALGORITHM, PBKDF2_SHA256_ALGORITHM, PasswordImportMigrationPlan,
    PasswordVerification, SCRYPT_ALGORITHM, encode_pbkdf2_sha256_hash, hash_password,
    hash_password_with_params, plan_password_import_migration, verify_password,
    verify_password_credential,
};
pub use qid_core::jwt::{Audience, JwtClaims, Signer, TokenData};
pub use totp::TotpVerifier;

mod credentials;
pub use credentials::{CredentialContext, realm_password_context, resolve_password_contexts};

mod screening;
