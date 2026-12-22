use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SamlProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sign_assertions: bool,
    #[serde(default)]
    pub encrypt_assertions: Option<String>,
    /// Maximum clock skew in seconds for SAML assertion validation.
    /// Applied to Conditions NotBefore / NotOnOrAfter and
    /// SubjectConfirmationData NotOnOrAfter.
    /// Default: 60 (OASIS SAML 2.0 profile recommendation).
    #[serde(default = "default_saml_clock_skew")]
    pub max_clock_skew_seconds: u64,
    /// Whether to include a W3C XMLDSig signature in the IdP metadata.
    /// Requires `idp_signing_key_pem_path`.
    #[serde(default)]
    pub sign_metadata: bool,
    /// Path to a PKCS#8 PEM private key used to produce W3C XMLDSig
    /// signatures on SAML Responses, Assertions, and the IdP metadata
    /// document. Required when SAML response/assertion signing or
    /// metadata signing is enabled. Also required whenever SAML is enabled
    /// for SSO/SLO SessionIndex binding, even when response/assertion and
    /// metadata signing are disabled. Rotating this key invalidates
    /// outstanding SessionIndexes.
    #[serde(default)]
    pub idp_signing_key_pem_path: Option<String>,
    /// Path to a PKCS#8 PEM private key used to decrypt incoming
    /// `<saml:EncryptedAssertion>` elements in the SAML bearer grant
    /// flow (RFC 7522). When set, the IdP will use this key to decrypt
    /// encrypted assertions submitted via
    /// `urn:ietf:params:oauth:grant-type:saml2-bearer`.
    #[serde(default)]
    pub idp_encryption_key_pem_path: Option<String>,
    /// Maximum number of incoming encrypted SAML assertion decryptions within
    /// one window, counted per configured realm and decryption key path.
    /// Absent means [`DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS`].
    #[serde(default)]
    pub decrypt_rate_limit_max_attempts: Option<u32>,
    /// Length in seconds of one encrypted assertion decryption window.
    /// Absent means [`DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS`].
    #[serde(default)]
    pub decrypt_rate_limit_window_seconds: Option<u64>,
    #[serde(default)]
    pub service_providers: Vec<SamlServiceProviderConfig>,
}

/// Default cap on RSA-OAEP decryptions of attacker-submitted SAML assertions.
pub const DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS: u32 = 60;

/// Default window for encrypted SAML assertion decryption attempts.
pub const DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS: u64 = 60;

fn default_saml_clock_skew() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SamlServiceProviderConfig {
    pub entity_id: String,
    pub acs_url: String,
    #[serde(default)]
    pub slo_url: Option<String>,
    #[serde(default)]
    pub name_id_formats: Vec<String>,
    #[serde(default)]
    pub attribute_release_policy: Vec<String>,
    #[serde(default)]
    pub signing_certificates: Vec<String>,
    #[serde(default)]
    pub encryption_certificates: Vec<String>,
    #[serde(default)]
    pub want_assertions_signed: bool,
}
