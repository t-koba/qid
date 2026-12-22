use super::name_id::select_name_id_format;
use super::*;

pub fn parse_post_binding_authn_request(
    form: &SamlPostBindingForm,
    relay_state_policy: &SamlRelayStatePolicy,
) -> QidResult<SamlAuthnRequest> {
    validate_relay_state(form.relay_state.as_deref(), relay_state_policy)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(form.saml_request.as_bytes())
        .map_err(|_| QidError::BadRequest {
            message: "SAMLRequest must be valid base64".to_string(),
        })?;
    let xml = String::from_utf8(bytes).map_err(|_| QidError::BadRequest {
        message: "SAMLRequest must decode to UTF-8 XML".to_string(),
    })?;
    inspect_saml_authn_request(&xml, form.relay_state.clone())
}

pub fn inspect_saml_authn_request(
    xml: &str,
    relay_state: Option<String>,
) -> QidResult<SamlAuthnRequest> {
    reject_insecure_saml_xml(xml)?;
    if count_start_tags(xml, "AuthnRequest") != 1 {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest must contain exactly one AuthnRequest element".to_string(),
        });
    }
    let authn_start =
        tag_positions(xml, "AuthnRequest")
            .next()
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML AuthnRequest is required".to_string(),
            })?;
    let tag_body = start_tag_body(&xml[authn_start..]).ok_or_else(|| QidError::BadRequest {
        message: "SAML AuthnRequest start tag is malformed".to_string(),
    })?;
    let id = attr_value(&tag_body, "ID").ok_or_else(|| QidError::BadRequest {
        message: "SAML AuthnRequest ID is required".to_string(),
    })?;
    let open_end = authn_start
        + xml[authn_start..]
            .find('>')
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML AuthnRequest start tag is malformed".to_string(),
            })?
        + 1;
    let close_start =
        find_close_tag(&xml[open_end..], "AuthnRequest").ok_or_else(|| QidError::BadRequest {
            message: "SAML AuthnRequest close tag is missing".to_string(),
        })?;
    let body = &xml[open_end..open_end + close_start];
    let issuer = text_values(body, "Issuer")
        .into_iter()
        .next()
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML AuthnRequest Issuer is required".to_string(),
        })?;
    let name_id_policy_format = tag_positions(body, "NameIDPolicy")
        .next()
        .and_then(|start| start_tag_body(&body[start..]))
        .and_then(|body| attr_value(&body, "Format"));
    Ok(SamlAuthnRequest {
        id,
        issuer,
        assertion_consumer_service_url: attr_value(&tag_body, "AssertionConsumerServiceURL"),
        destination: attr_value(&tag_body, "Destination"),
        protocol_binding: attr_value(&tag_body, "ProtocolBinding"),
        name_id_policy_format,
        force_authn: parse_saml_bool_attr(&tag_body, "ForceAuthn")?,
        is_passive: parse_saml_bool_attr(&tag_body, "IsPassive")?,
        relay_state,
        raw_xml: xml.to_string(),
    })
}

pub fn validate_authn_request_for_sp(
    req: &SamlAuthnRequest,
    sp: &SamlServiceProviderMetadata,
    expected_destination: Option<&str>,
) -> QidResult<()> {
    if req.issuer != sp.entity_id {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest issuer does not match SP metadata".to_string(),
        });
    }
    if let Some(expected_destination) = expected_destination
        && req.destination.as_deref() != Some(expected_destination)
    {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest destination does not match this SSO endpoint".to_string(),
        });
    }
    if let Some(protocol_binding) = &req.protocol_binding
        && protocol_binding != HTTP_POST_BINDING
        && protocol_binding != ARTIFACT_BINDING
    {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest ProtocolBinding must be HTTP-POST or HTTP-Artifact"
                .to_string(),
        });
    }
    if req
        .assertion_consumer_service_url
        .as_deref()
        .is_some_and(|acs| acs != sp.acs_url)
    {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest ACS URL does not match SP metadata".to_string(),
        });
    }
    if let Some(format) = &req.name_id_policy_format
        && !sp.name_id_formats.is_empty()
        && !sp.name_id_formats.iter().any(|known| known == format)
    {
        return Err(QidError::BadRequest {
            message: "SAML AuthnRequest requested unsupported NameID format".to_string(),
        });
    }
    validate_authn_request_signature_profile(req, sp)?;
    Ok(())
}

pub fn parse_post_binding_logout_request(
    form: &SamlPostBindingForm,
    relay_state_policy: &SamlRelayStatePolicy,
) -> QidResult<SamlLogoutRequest> {
    validate_relay_state(form.relay_state.as_deref(), relay_state_policy)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(form.saml_request.as_bytes())
        .map_err(|_| QidError::BadRequest {
            message: "SAMLRequest must be valid base64".to_string(),
        })?;
    let xml = String::from_utf8(bytes).map_err(|_| QidError::BadRequest {
        message: "SAMLRequest must decode to UTF-8 XML".to_string(),
    })?;
    inspect_saml_logout_request(&xml, form.relay_state.clone())
}

pub fn inspect_saml_logout_request(
    xml: &str,
    relay_state: Option<String>,
) -> QidResult<SamlLogoutRequest> {
    reject_insecure_saml_xml(xml)?;
    if count_start_tags(xml, "LogoutRequest") != 1 {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest must contain exactly one LogoutRequest element"
                .to_string(),
        });
    }
    let logout_start =
        tag_positions(xml, "LogoutRequest")
            .next()
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML LogoutRequest is required".to_string(),
            })?;
    let tag_body = start_tag_body(&xml[logout_start..]).ok_or_else(|| QidError::BadRequest {
        message: "SAML LogoutRequest start tag is malformed".to_string(),
    })?;
    let id = attr_value(&tag_body, "ID").ok_or_else(|| QidError::BadRequest {
        message: "SAML LogoutRequest ID is required".to_string(),
    })?;
    let open_end = logout_start
        + xml[logout_start..]
            .find('>')
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML LogoutRequest start tag is malformed".to_string(),
            })?
        + 1;
    let close_start =
        find_close_tag(&xml[open_end..], "LogoutRequest").ok_or_else(|| QidError::BadRequest {
            message: "SAML LogoutRequest close tag is missing".to_string(),
        })?;
    let body = &xml[open_end..open_end + close_start];
    let issuer = text_values(body, "Issuer")
        .into_iter()
        .next()
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML LogoutRequest Issuer is required".to_string(),
        })?;
    // Consume the subject only from a direct SAML child of the signed request.
    let doc = roxmltree::Document::parse(xml).map_err(|err| QidError::BadRequest {
        message: format!("SAML LogoutRequest XML parse error: {err}"),
    })?;
    let mut names = doc
        .root_element()
        .children()
        .filter(|node| node.has_tag_name(("urn:oasis:names:tc:SAML:2.0:assertion", "NameID")));
    let name = names.next();
    if names.next().is_some() || name.is_some_and(|node| node.children().any(|n| n.is_element())) {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest must contain a single text NameID".to_string(),
        });
    }
    Ok(SamlLogoutRequest {
        id,
        issuer,
        destination: attr_value(&tag_body, "Destination"),
        name_id: name.map(|node| {
            let value: String = node
                .children()
                .filter(|child| child.is_text())
                .filter_map(|child| child.text())
                .collect();
            value.trim().to_string()
        }),
        name_id_format: name
            .and_then(|node| node.attribute("Format"))
            .map(str::to_string),
        session_indexes: text_values(body, "SessionIndex"),
        relay_state,
        raw_xml: xml.to_string(),
    })
}

pub fn validate_logout_request_for_sp(
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    expected_destination: Option<&str>,
) -> QidResult<SamlXmlSignatureProfile> {
    if req.issuer != sp.entity_id {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest issuer does not match SP metadata".to_string(),
        });
    }
    if let Some(expected_destination) = expected_destination
        && req.destination.as_deref() != Some(expected_destination)
    {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest destination does not match this SLO endpoint".to_string(),
        });
    }
    let profile = inspect_xml_signature_profile(&req.raw_xml, "LogoutRequest")?;
    if profile.reference_uri.as_deref() != Some(&format!("#{}", req.id)) {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest signature must reference the LogoutRequest ID".to_string(),
        });
    }
    let signing_certificate =
        profile
            .signing_certificate
            .as_ref()
            .ok_or_else(|| QidError::BadRequest {
                message: "SAML LogoutRequest signature must include an X509Certificate".to_string(),
            })?;
    if !sp
        .signing_certificates
        .iter()
        .any(|trusted| trusted == signing_certificate)
    {
        return Err(QidError::BadRequest {
            message: "SAML LogoutRequest signing certificate is not trusted".to_string(),
        });
    }
    // The certificate was matched against SP metadata above. Load only its key.
    let algorithm = profile
        .signature_method
        .as_deref()
        .and_then(crate::xmldsig::SamlXmlSignatureAlgorithm::from_uri)
        .unwrap_or(crate::xmldsig::SamlXmlSignatureAlgorithm::RsaSha256);
    let public_key_pem = crate::xmldsig::cert_pem_to_public_key_pem_from_pem(signing_certificate)?;
    crate::verify_saml_xml_signature_for(
        crate::SamlSignatureInputs {
            document: &req.raw_xml,
            public_key_pem: public_key_pem.as_bytes(),
            profile: algorithm,
        },
        crate::SignedSamlElement::LogoutRequest,
    )?;
    Ok(profile)
}

pub fn build_assertion_request_from_authn(
    req: &SamlAuthnRequest,
    sp: &SamlServiceProviderMetadata,
    idp_issuer: &str,
    subject: SamlSubject,
    issued_at: u64,
    ttl_seconds: u64,
    session_index: Option<String>,
) -> QidResult<SamlAssertionRequest> {
    if ttl_seconds == 0 {
        return Err(QidError::BadRequest {
            message: "SAML assertion ttl must be positive".to_string(),
        });
    }
    validate_authn_request_for_sp(req, sp, None)?;
    Ok(SamlAssertionRequest {
        issuer: idp_issuer.to_string(),
        sp_entity_id: sp.entity_id.clone(),
        acs_url: req
            .assertion_consumer_service_url
            .clone()
            .unwrap_or_else(|| sp.acs_url.clone()),
        request_id: Some(req.id.clone()),
        subject,
        name_id_format: select_name_id_format(sp, req.name_id_policy_format.as_deref()),
        issued_at,
        not_on_or_after: issued_at + ttl_seconds,
        session_index,
        attribute_release_policy: sp.attribute_release_policy.clone(),
    })
}

pub fn subject_from_browser_session(subject: &SamlBrowserSubject) -> SamlSubject {
    SamlSubject {
        user_id: subject.user.id.clone(),
        email: subject.user.email.clone(),
        display_name: subject.user.display_name.clone(),
        groups: vec![],
    }
}

pub fn build_saml_post_response(
    issued: &SamlIssuedResponse,
    acs_url: &str,
    relay_state: Option<&str>,
) -> SamlPostResponse {
    build_saml_post_response_xml(&issued.xml, acs_url, relay_state)
}

pub fn build_saml_logout_post_response(
    issued: &SamlIssuedLogoutResponse,
    slo_url: &str,
    relay_state: Option<&str>,
) -> SamlPostResponse {
    build_saml_post_response_xml(&issued.xml, slo_url, relay_state)
}

pub fn build_saml_post_response_xml(
    xml: &str,
    destination_url: &str,
    relay_state: Option<&str>,
) -> SamlPostResponse {
    let saml_response = base64::engine::general_purpose::STANDARD.encode(xml.as_bytes());
    let relay_state_input = relay_state
        .map(|value| {
            format!(
                r#"<input type="hidden" name="RelayState" value="{}"/>"#,
                xml_escape(value)
            )
        })
        .unwrap_or_default();
    let html = format!(
        r#"<!doctype html>
<html>
  <body onload="document.forms[0].submit()">
    <form method="post" action="{acs_url}">
      <input type="hidden" name="SAMLResponse" value="{saml_response}"/>
      {relay_state_input}
      <noscript><button type="submit">Continue</button></noscript>
    </form>
  </body>
</html>"#,
        acs_url = xml_escape(destination_url),
        saml_response = xml_escape(&saml_response),
        relay_state_input = relay_state_input,
    );
    SamlPostResponse {
        acs_url: destination_url.to_string(),
        relay_state: relay_state.map(ToString::to_string),
        saml_response,
        html,
    }
}
