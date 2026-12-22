use super::*;
use qid_core::jwt::{Audience, JwtClaims, Signer};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use std::collections::HashMap;

struct Fixture {
    issuer_signer: LocalSigner,
    holder_private_pem: String,
    issuer: String,
    vct: String,
    status: VcCredentialStatusRecord,
    audience: String,
    nonce: String,
    now: u64,
    issuer_jwt: String,
    disclosures: Vec<String>,
    sd_part: String,
    kb_jwt: String,
    presentation: String,
}
mod fixtures;
mod holder_binding;
mod issuer_trust;
mod presentation;
mod subject;
