use super::oauth_saml_subject_id;

#[test]
fn realm_scoping() -> Result<(), Box<dyn std::error::Error>> {
    let assertion: qid_saml::SamlBearerAssertion =
        serde_json::from_str(include_str!("../../../tests/data/saml-subject.json"))?;
    assert_ne!(
        oauth_saml_subject_id("realm-a", &assertion)?,
        oauth_saml_subject_id("realm-b", &assertion)?
    );
    Ok(())
}
