use super::name_id::{compute_pairwise_id, name_id_value, persistent_name_id_value};
use super::*;

pub fn build_saml_response(
    req: &SamlAssertionRequest,
    pairwise_secret: Option<&qid_core::config::PairwiseSubjectSecret>,
) -> QidResult<SamlIssuedResponse> {
    if req.not_on_or_after <= req.issued_at {
        return Err(QidError::BadRequest {
            message: "SAML assertion expiry must be after issue time".to_string(),
        });
    }
    let response_id = saml_id("resp", &format!("{}:{}", req.issuer, req.issued_at));
    let assertion_id = saml_id(
        "assert",
        &format!(
            "{}:{}:{}",
            req.subject.user_id, req.sp_entity_id, req.issued_at
        ),
    );
    let issue_instant = saml_time(req.issued_at);
    let not_on_or_after = saml_time(req.not_on_or_after);
    let name_id = if req.name_id_format == PERSISTENT_NAME_ID_FORMAT {
        persistent_name_id_value(
            &req.issuer,
            &req.subject.user_id,
            &req.sp_entity_id,
            pairwise_secret,
        )?
    } else {
        name_id_value(&req.subject, &req.name_id_format)?
    };
    let name_id = xml_escape(&name_id);
    let name_id_format = xml_escape(&req.name_id_format);
    let issuer = xml_escape(&req.issuer);
    let sp_entity_id = xml_escape(&req.sp_entity_id);
    let acs_url = xml_escape(&req.acs_url);
    let request_id_attr = req
        .request_id
        .as_ref()
        .map(|id| format!(r#" InResponseTo="{}""#, xml_escape(id)))
        .unwrap_or_default();
    let session_index_attr = req
        .session_index
        .as_ref()
        .map(|id| format!(r#" SessionIndex="{}""#, xml_escape(id)))
        .unwrap_or_default();
    let allowed = |name: &str| -> bool {
        req.attribute_release_policy.is_empty()
            || req.attribute_release_policy.contains(&name.to_string())
    };
    let pairwise_id = if allowed("pairwise-id") {
        let secret = pairwise_secret.ok_or_else(|| QidError::Config {
            message: format!(
                "SAML realm {} request {:?}: pairwise-id requires realms[].pairwise_subject_secret with at least {} bytes",
                req.issuer, req.request_id, qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
            ),
        })?;
        if secret.as_bytes().len() < qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES {
            return Err(QidError::Config {
                message: format!(
                    "SAML realm {} request {:?}: realms[].pairwise_subject_secret must be at least {} bytes",
                    req.issuer,
                    req.request_id,
                    qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
                ),
            });
        }
        Some(compute_pairwise_id(
            &req.issuer,
            &req.subject.user_id,
            &req.sp_entity_id,
            secret,
        ))
    } else {
        None
    };
    let mut attributes = String::new();
    // SAML subject identifier attributes (subject-id / pairwise-id)
    if allowed("subject-id") {
        push_attribute(
            &mut attributes,
            "urn:oasis:names:tc:SAML:attribute:subject-id",
            &req.subject.user_id,
        );
    }
    if let Some(pairwise_id) = pairwise_id {
        push_attribute(
            &mut attributes,
            "urn:oasis:names:tc:SAML:attribute:pairwise-id",
            &pairwise_id,
        );
    }
    if let Some(email) = &req.subject.email
        && allowed("email")
    {
        push_attribute(&mut attributes, "email", email);
    }
    if let Some(display_name) = &req.subject.display_name
        && allowed("displayName")
    {
        push_attribute(&mut attributes, "displayName", display_name);
    }
    if !req.subject.groups.is_empty() && allowed("groups") {
        attributes.push_str(r#"<saml:Attribute Name="groups">"#);
        for group in &req.subject.groups {
            attributes.push_str(&format!(
                r#"<saml:AttributeValue>{}</saml:AttributeValue>"#,
                xml_escape(group)
            ));
        }
        attributes.push_str("</saml:Attribute>");
    }
    let attribute_statement = if attributes.is_empty() {
        String::new()
    } else {
        format!("<saml:AttributeStatement>{attributes}</saml:AttributeStatement>")
    };
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{response_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{acs_url}"{request_id_attr}>
  <saml:Issuer>{issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="{issue_instant}">
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="{name_id_format}">{name_id}</saml:NameID>
      <saml:SubjectConfirmation Method="{BEARER_CONFIRMATION_METHOD}">
        <saml:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}" Recipient="{acs_url}"{request_id_attr}/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{issue_instant}" NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction><saml:Audience>{sp_entity_id}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}"{session_index_attr}>
      <saml:AuthnContext><saml:AuthnContextClassRef>{PASSWORD_PROTECTED_TRANSPORT_AUTHN_CONTEXT}</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    {attribute_statement}
  </saml:Assertion>
</samlp:Response>"#
    );
    reject_insecure_saml_xml(&xml)?;
    metrics::counter!("qid_saml_assertions_issued_total").increment(1);
    Ok(SamlIssuedResponse {
        response_id,
        assertion_id,
        xml,
    })
}

pub fn build_saml_logout_response(
    issuer: &str,
    destination: &str,
    in_response_to: &str,
    issued_at: u64,
) -> QidResult<SamlIssuedLogoutResponse> {
    if destination.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "SAML LogoutResponse destination is required".to_string(),
        });
    }
    if in_response_to.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "SAML LogoutResponse InResponseTo is required".to_string(),
        });
    }
    let response_id = saml_id(
        "logout_resp",
        &format!("{issuer}:{destination}:{in_response_to}:{issued_at}"),
    );
    let issue_instant = saml_time(issued_at);
    let destination_value = destination.to_string();
    let in_response_to_value = in_response_to.to_string();
    let issuer = xml_escape(issuer);
    let destination = xml_escape(destination);
    let in_response_to = xml_escape(in_response_to);
    let xml = format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{response_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{destination}" InResponseTo="{in_response_to}">
  <saml:Issuer>{issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
</samlp:LogoutResponse>"#
    );
    reject_insecure_saml_xml(&xml)?;
    Ok(SamlIssuedLogoutResponse {
        response_id,
        in_response_to: in_response_to_value,
        destination: destination_value,
        xml,
    })
}
