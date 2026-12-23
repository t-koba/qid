use qid_core::models::VcCredentialStatusRecord;

use super::types::SdJwtCredential;

pub(super) fn new_credential_id() -> String {
    let mut id_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id_bytes);
    qid_core::util::base64_url_encode(&id_bytes)
}

pub fn credential_status_record(
    realm_id: &str,
    credential: &SdJwtCredential,
) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: credential.status.credential_id.clone(),
        realm_id: realm_id.to_string(),
        subject: credential.subject.clone(),
        issuer: credential.issuer.clone(),
        status_list_uri: credential.status.status_list_uri.clone(),
        issued_at: credential.issued_at,
        expires_at: credential.expires_at,
        revoked: credential.status.revoked,
        revocation_reason: credential.status.revocation_reason.clone(),
        revoked_at: None,
        status_list_index: None,
    }
}
