//! Signer stand-in shared by the session integration tests.

pub struct TestSigner;

impl qid_core::jwt::Signer for TestSigner {
    fn sign(&self, _claims: &qid_core::jwt::JwtClaims) -> anyhow::Result<String> {
        Ok("test-token".to_string())
    }

    fn sign_with_typ(
        &self,
        _claims: &qid_core::jwt::JwtClaims,
        _typ: &str,
    ) -> anyhow::Result<String> {
        Ok("test-token".to_string())
    }

    fn decode_signature_only(
        &self,
        _token: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
        anyhow::bail!("test signer does not decode tokens")
    }

    fn decode_with_aud(
        &self,
        _token: &str,
        _aud: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
        anyhow::bail!("test signer does not decode tokens")
    }

    fn algorithm(&self) -> &'static str {
        "HS256"
    }
}
