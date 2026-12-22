use super::*;

pub fn inspect_saml_response_profile(xml: &str) -> QidResult<SamlResponseProfile> {
    reject_insecure_saml_xml(xml)?;
    let response_count = count_start_tags(xml, "Response");
    if response_count != 1 {
        return Err(QidError::BadRequest {
            message: "SAML response must contain exactly one Response element".to_string(),
        });
    }
    let assertion_ids = element_ids(xml, "Assertion");
    if assertion_ids.len() > 1 {
        return Err(QidError::BadRequest {
            message: "SAML response must not contain multiple Assertion elements".to_string(),
        });
    }
    Ok(SamlResponseProfile {
        response_id: attr_value_after(xml, "Response", "ID"),
        assertion_ids,
        destination: attr_value_after(xml, "Response", "Destination"),
        in_response_to: attr_value_after(xml, "Response", "InResponseTo"),
    })
}

/// Validate a bearer Assertion using only caller-selected, configured signing certificates.
/// Embedded XMLDSig KeyInfo is never a trust source or fallback. A successful signature
/// does not establish issuer authorization; the caller must bind the returned issuer to
/// the provider associated with these certificates.
pub fn validate_saml_bearer_assertion(
    xml: &str,
    expected_audiences: &[&str],
    expected_recipient: &str,
    now_epoch: u64,
    clock_skew_seconds: u64,
    trusted_signing_certificates: &[String],
) -> QidResult<SamlBearerAssertion> {
    reject_insecure_saml_xml(xml)?;
    if count_start_tags(xml, "Response") > 0 {
        return Err(QidError::BadRequest {
            message: "SAML bearer grant requires a bare Assertion, not a Response".to_string(),
        });
    }
    if count_start_tags(xml, "Assertion") != 1 {
        return Err(QidError::BadRequest {
            message: "SAML bearer assertion must contain exactly one Assertion".to_string(),
        });
    }
    if trusted_signing_certificates.is_empty() {
        return Err(QidError::Unauthorized {
            message: "SAML bearer Assertion has no configured signing certificate trust".into(),
        });
    }
    let verified = verify_bearer_assertion_signature(xml, trusted_signing_certificates)?;
    let doc = verified.document();
    let assertion = verified.target();
    if doc.document_element() != Some(assertion) {
        return Err(QidError::BadRequest {
            message: "SAML bearer grant requires a bare Assertion, not a Response".into(),
        });
    }
    let assertion_id = attribute(doc, assertion, "ID")
        .ok_or_else(|| QidError::BadRequest {
            message: "verified SAML ID is missing".into(),
        })?
        .to_string();
    let issuer = assertion_text(doc, assertion_child(doc, assertion, "Issuer")?);
    if issuer.is_empty() {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion Issuer must not be empty".into(),
        });
    }
    let (subject_node, name_id) = bearer_subject(doc, assertion)?;
    let conditions_node = bearer_conditions(doc, assertion, expected_audiences)?;
    let data = bearer_confirmation(doc, subject_node, expected_recipient)?;
    let expires_at = bearer_validity(doc, data, conditions_node, now_epoch, clock_skew_seconds)?;
    let auth_time = children_named(doc, assertion, ASSERTION_NS, "AuthnStatement")
        .first()
        .copied()
        .map(|node| assertion_epoch(doc, node, "AuthnInstant"))
        .transpose()?
        .flatten();
    Ok(SamlBearerAssertion {
        assertion_id,
        issuer,
        name_id,
        audience: expected_recipient.to_string(),
        expires_at,
        auth_time,
    })
}

fn verify_bearer_assertion_signature<'a>(
    xml: &'a str,
    trusted_signing_certificates: &[String],
) -> QidResult<crate::verification::VerifiedSamlDocument<'a>> {
    let profile = inspect_xml_signature_profile(xml, "Assertion")?;
    let algorithm = profile
        .signature_method
        .as_deref()
        .and_then(crate::xmldsig::SamlXmlSignatureAlgorithm::from_uri)
        .ok_or_else(|| QidError::BadRequest {
            message: "SAML bearer Assertion signature method is unsupported".into(),
        })?;

    // The certificate list is provided by the caller's configured trust policy.
    // KeyInfo is never used to select a verification key or establish trust.
    let mut verified = None;
    let mut last_error = None;
    for certificate in trusted_signing_certificates {
        let public_key_pem = match crate::xmldsig::cert_pem_to_public_key_pem_from_pem(certificate)
        {
            Ok(key) => key,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        match crate::verify_saml_xml_signature_for(
            crate::SamlSignatureInputs {
                document: xml,
                public_key_pem: public_key_pem.as_bytes(),
                profile: algorithm,
            },
            crate::SignedSamlElement::Assertion,
        ) {
            Ok(document) => {
                verified = Some(document);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    verified.ok_or_else(|| {
        last_error.unwrap_or_else(|| QidError::Unauthorized {
            message: "SAML XML signature verification failed".into(),
        })
    })
}

fn assertion_child(doc: &Document<'_>, parent: NodeId, name: &str) -> QidResult<NodeId> {
    let children = children_named(doc, parent, ASSERTION_NS, name);
    if children.len() != 1 {
        return Err(QidError::BadRequest {
            message: format!("SAML bearer Assertion requires exactly one {name}"),
        });
    }
    Ok(children[0])
}

fn assertion_text(doc: &Document<'_>, node: NodeId) -> String {
    doc.text_content_deep(node).trim().to_string()
}

fn assertion_epoch(doc: &Document<'_>, node: NodeId, name: &str) -> QidResult<Option<u64>> {
    attribute(doc, node, name)
        .map(|s| {
            s.parse::<u64>().map_err(|_| QidError::BadRequest {
                message: format!("SAML {name} must be epoch seconds"),
            })
        })
        .transpose()
}

fn bearer_subject(doc: &Document<'_>, assertion: NodeId) -> QidResult<(NodeId, SamlNameId)> {
    let subject_node = assertion_child(doc, assertion, "Subject")?;
    let name_id_node = assertion_child(doc, subject_node, "NameID")?;
    let name_id_value = assertion_text(doc, name_id_node);
    if name_id_value.is_empty() {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion NameID must not be empty".into(),
        });
    }
    let name_id = SamlNameId {
        value: name_id_value,
        format: attribute(doc, name_id_node, "Format").map(ToOwned::to_owned),
        name_qualifier: attribute(doc, name_id_node, "NameQualifier").map(ToOwned::to_owned),
        sp_name_qualifier: attribute(doc, name_id_node, "SPNameQualifier").map(ToOwned::to_owned),
        sp_provided_id: attribute(doc, name_id_node, "SPProvidedID").map(ToOwned::to_owned),
    };
    Ok((subject_node, name_id))
}

fn bearer_conditions(
    doc: &Document<'_>,
    assertion: NodeId,
    expected_audiences: &[&str],
) -> QidResult<NodeId> {
    let conditions = children_named(doc, assertion, ASSERTION_NS, "Conditions");
    if conditions.len() != 1 {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion requires exactly one direct Conditions".into(),
        });
    }
    let conditions_node = conditions[0];
    let restrictions = children_named(doc, conditions_node, ASSERTION_NS, "AudienceRestriction");
    let condition_element_children = doc
        .children(conditions_node)
        .into_iter()
        .filter(|child| doc.element(*child).is_some())
        .count();
    if restrictions.len() != condition_element_children {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion Conditions contains an unsupported child".into(),
        });
    }
    let audience_mismatch = || QidError::BadRequest {
        message: "SAML bearer Assertion audience does not match authorization server".into(),
    };
    if restrictions.is_empty() || expected_audiences.is_empty() {
        return Err(audience_mismatch());
    }
    for restriction in restrictions {
        let audiences = children_named(doc, restriction, ASSERTION_NS, "Audience");
        let element_children = doc
            .children(restriction)
            .into_iter()
            .filter(|child| doc.element(*child).is_some())
            .count();
        if audiences.is_empty()
            || audiences.len() != element_children
            || !audiences.iter().any(|audience| {
                expected_audiences
                    .iter()
                    .any(|expected| assertion_text(doc, *audience) == *expected)
            })
        {
            return Err(audience_mismatch());
        }
    }
    Ok(conditions_node)
}

fn bearer_confirmation(
    doc: &Document<'_>,
    subject_node: NodeId,
    expected_recipient: &str,
) -> QidResult<NodeId> {
    let confirmation = assertion_child(doc, subject_node, "SubjectConfirmation")?;
    if attribute(doc, confirmation, "Method") != Some(BEARER_CONFIRMATION_METHOD) {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion SubjectConfirmation Method must be bearer".into(),
        });
    }
    let data = assertion_child(doc, confirmation, "SubjectConfirmationData")?;
    if attribute(doc, data, "NotBefore").is_some() {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion SubjectConfirmationData NotBefore is unsupported"
                .into(),
        });
    }
    if attribute(doc, data, "Recipient") != Some(expected_recipient) {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion recipient does not match token endpoint".into(),
        });
    }
    Ok(data)
}

fn bearer_validity(
    doc: &Document<'_>,
    data: NodeId,
    conditions_node: NodeId,
    now_epoch: u64,
    clock_skew_seconds: u64,
) -> QidResult<u64> {
    // Retain the existing epoch-seconds Conditions subset; no date/time or
    // additional condition interpretation is introduced by the verifier swap.
    let expires_at =
        assertion_epoch(doc, data, "NotOnOrAfter")?.ok_or_else(|| QidError::BadRequest {
            message: "SAML bearer Assertion SubjectConfirmationData NotOnOrAfter is required"
                .into(),
        })?;
    if expires_at <= now_epoch.saturating_sub(clock_skew_seconds) {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion has expired".into(),
        });
    }
    if let Some(not_before) = assertion_epoch(doc, conditions_node, "NotBefore")?
        && not_before > now_epoch.saturating_add(clock_skew_seconds)
    {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion is not yet valid".into(),
        });
    }
    if let Some(expiry) = assertion_epoch(doc, conditions_node, "NotOnOrAfter")?
        && expiry <= now_epoch.saturating_sub(clock_skew_seconds)
    {
        return Err(QidError::BadRequest {
            message: "SAML bearer Assertion conditions have expired".into(),
        });
    }
    Ok(expires_at)
}
