use super::*;

const TEST_CERT: &str = include_str!("../../../../../qid-saml/tests/data/test-sp.crt");

const TEST_KEY: &str = include_str!("../../../../../qid-saml/tests/data/test-sp.key");

fn provider() -> InboundIdentityProvider {
    InboundIdentityProvider {
        id: "partner-saml".to_string(),
        kind: crate::InboundProviderKind::Saml,
        issuer: "https://idp.partner.example/metadata".to_string(),
        enabled: true,
        domains: vec!["partner.example".to_string()],
        social_provider: None,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jit_provisioning: true,
        account_linking: true,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: vec![TEST_CERT.to_string()],
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }
}

fn unsigned_response(audience: &str) -> String {
    response_with_subject_confirmation_data(
        audience,
        r#"Recipient="https://id.example.com/federation/corp/saml/acs" NotOnOrAfter="1700000300""#,
    )
}

fn response_with_subject_confirmation_data(
    audience: &str,
    confirmation_data_attrs: &str,
) -> String {
    response_with_conditions(
        &format!(
            r#"<saml:Conditions NotBefore="1699999990" NotOnOrAfter="1700000300"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#
        ),
        confirmation_data_attrs,
        "",
    )
}

fn response_with_conditions(
    conditions_xml: &str,
    confirmation_data_attrs: &str,
    extra_xml: &str,
) -> String {
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="resp-1" Version="2.0" IssueInstant="1700000000" Destination="https://id.example.com/federation/corp/saml/acs">
  <saml:Issuer>https://idp.partner.example/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="assert-1" Version="2.0" IssueInstant="1700000000">
    <saml:Issuer>https://idp.partner.example/metadata</saml:Issuer>
    <saml:Subject>
      <saml:NameID>subject@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData {confirmation_data_attrs}/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    {conditions_xml}
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>subject@example.com</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>{extra_xml}
  </saml:Assertion>
</samlp:Response>"#
    )
}

fn sign_response(unsigned: &str) -> String {
    sign_target(unsigned, "assert-1")
}

fn sign_target(unsigned: &str, id: &str) -> String {
    qid_saml::sign_saml_document_with_key(
        unsigned,
        if id == "assert-1" {
            qid_saml::SamlSigningElement::Assertion
        } else {
            qid_saml::SamlSigningElement::Response
        },
        id,
        qid_saml::SamlXmlSignatureAlgorithm::RsaSha256,
        TEST_KEY.as_bytes(),
    )
    .unwrap()
}

fn signed_response(audience: &str) -> String {
    sign_response(&unsigned_response(audience))
}

fn signed_response_with_extra_condition(condition: &str) -> String {
    let unsigned = unsigned_response("https://id.example.com/realms/corp").replace(
        "</saml:Conditions>",
        &format!("{condition}</saml:Conditions>"),
    );
    sign_response(&unsigned)
}

fn validate_test_response(xml: &str) -> Result<ValidatedSamlAcsResponse, QidError> {
    validate_saml_acs_response(
        xml,
        &provider(),
        "https://id.example.com/realms/corp",
        "https://id.example.com/federation/corp/saml/acs",
        1_700_000_000,
        60,
    )
}

/// Test cache with a manually advanced clock for deterministic TTL probes.
struct ManualClockCache {
    now: std::sync::Mutex<u64>,
    store: std::sync::Mutex<std::collections::HashMap<String, (Vec<u8>, u64)>>,
}

impl ManualClockCache {
    fn new(now: u64) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
            store: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Move the manual clock forward; entries expire lazily on access.
    fn advance(&self, now: u64) {
        *self.now.lock().unwrap() = now;
    }
}

impl qid_core::cache::SharedCache for ManualClockCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let now = *self.now.lock().unwrap();
        let store = self.store.lock().unwrap();
        store
            .get(key)
            .filter(|(_, expires_at)| *expires_at > now)
            .map(|(value, _)| value.clone())
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> qid_core::QidResult<()> {
        let now = *self.now.lock().unwrap();
        self.store
            .lock()
            .unwrap()
            .insert(key.to_string(), (value, now.saturating_add(ttl_seconds)));
        Ok(())
    }

    fn set_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl_seconds: u64,
    ) -> qid_core::QidResult<bool> {
        if self.get(key).is_some() {
            return Ok(false);
        }
        self.set(key, value, ttl_seconds)?;
        Ok(true)
    }

    fn delete(&self, key: &str) {
        self.store.lock().unwrap().remove(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        let now = *self.now.lock().unwrap();
        let mut store = self.store.lock().unwrap();
        let live = store
            .get(key)
            .is_some_and(|(_, expires_at)| *expires_at > now);
        if live {
            store.remove(key).map(|(value, _)| value)
        } else {
            None
        }
    }
}

mod audience;
mod conditions;
mod namespaces;
mod replay;
mod signature;
mod subject;
mod timestamp;
