use super::*;

/// NameID formats advertised in realm metadata. Email is always supported;
/// persistent is advertised when a configured SP can request it and the realm
/// has a usable secret to key the pairwise value.
pub(crate) fn metadata_name_id_formats(
    providers: &[SamlServiceProviderConfig],
    pairwise_secret: Option<&PairwiseSubjectSecret>,
) -> Vec<&'static str> {
    let mut formats = vec![EMAIL_NAME_ID_FORMAT];
    let persistent_supported = pairwise_secret.is_some_and(|secret| {
        secret.as_bytes().len() >= qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
    });
    if persistent_supported
        && providers.iter().any(|sp| {
            sp.name_id_formats
                .iter()
                .any(|format| format == PERSISTENT_NAME_ID_FORMAT)
        })
    {
        formats.push(PERSISTENT_NAME_ID_FORMAT);
    }
    formats
}

pub(super) async fn metadata<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !realm_config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }

    let entity_id = &realm_config.issuer;
    let sso_url = format!(
        "{}/saml/{}/sso",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let slo_url = format!(
        "{}/saml/{}/slo",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let artifact_url = format!(
        "{}/saml/{}/artifact",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm),
    );
    let metadata_id = format!("metadata-{}", ulid::Ulid::new());
    let name_id_formats = metadata_name_id_formats(
        &realm_config.protocols.saml.service_providers,
        realm_config.pairwise_subject_secret.as_ref(),
    )
    .iter()
    .map(|format| format!("    <NameIDFormat>{format}</NameIDFormat>"))
    .collect::<Vec<_>>()
    .join("\n");
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="{metadata_id}" entityID="{entity_id}">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
{name_id_formats}
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso_url}"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="{sso_url}"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo_url}"/>
    <ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="{artifact_url}" index="0"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#
    );
    if realm_config.protocols.saml.sign_metadata {
        let key_path = match realm_config
            .protocols
            .saml
            .idp_signing_key_pem_path
            .as_deref()
        {
            Some(path) => path,
            None => {
                return saml_config_error(
                    "SAML metadata signing requires idp_signing_key_pem_path",
                );
            }
        };
        let private_key_pem = match std::fs::read(key_path) {
            Ok(key) => key,
            Err(e) => {
                return saml_config_error(&format!(
                    "failed to read SAML metadata signing key: {e}"
                ));
            }
        };
        match crate::xmldsig::sign_saml_document_with_key(
            &xml,
            crate::xmldsig::SamlSigningElement::EntityDescriptor,
            &metadata_id,
            crate::xmldsig::SamlXmlSignatureAlgorithm::RsaSha256,
            &private_key_pem,
        ) {
            Ok(signed) => xml = signed,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "metadata_signing_failed",
                        "message": e.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    }
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        xml,
    )
        .into_response()
}
