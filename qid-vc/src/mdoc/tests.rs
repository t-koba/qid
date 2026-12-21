use super::*;

#[test]
fn mdoc_document_round_trip() {
    let mut ns = MdocNamespace::new();
    ns.insert(MdocDataElement {
        identifier: "family_name".to_string(),
        value: MdocDataElementValue::Text("Doe".to_string()),
    });
    ns.insert(MdocDataElement {
        identifier: "age".to_string(),
        value: MdocDataElementValue::Integer(35),
    });
    let mut namespaces = BTreeMap::new();
    namespaces.insert("org.iso.18013.5.1".to_string(), ns);
    let document = build_mdoc_document(
        "org.iso.18013.5.1.mDL",
        namespaces,
        MdocIssuerSigned::default(),
    );
    let family = require_mdoc_element(&document, "org.iso.18013.5.1", "family_name").unwrap();
    assert_eq!(family.value.as_text(), Some("Doe"));
}

#[test]
fn mdoc_unsigned_document_round_trips_through_cbor() {
    let mut ns = MdocNamespace::new();
    ns.insert(MdocDataElement {
        identifier: "family_name".to_string(),
        value: MdocDataElementValue::Text("Doe".to_string()),
    });
    let mut namespaces = BTreeMap::new();
    namespaces.insert("org.iso.18013.5.1".to_string(), ns);
    let document = build_mdoc_document(
        "org.iso.18013.5.1.mDL",
        namespaces,
        MdocIssuerSigned::default(),
    );
    let bytes = encode_mdoc_document(&document).unwrap();
    let decoded = decode_mdoc_document(&bytes).unwrap();
    assert_eq!(decoded, document);
}

#[test]
fn mdoc_encode_refuses_issuer_signed_material() {
    let signed = build_mdoc_document(
        "org.iso.18013.5.1.mDL",
        BTreeMap::new(),
        MdocIssuerSigned {
            mso_bytes: vec![1, 2, 3],
            signature_chain: vec![MdocCertificate {
                usage: MdocCertificateUsage::Issuer,
                certificate_der: vec![4, 5, 6],
            }],
        },
    );
    let err = encode_mdoc_document(&signed).unwrap_err();
    assert!(
        err.to_string()
            .contains("issuer-signed material is not supported"),
        "signed documents must fail closed instead of serializing lossily, got {err:?}"
    );
}

#[test]
fn mdoc_missing_element_is_an_error() {
    let document = MdocDocument {
        doc_type: "org.iso.18013.5.1.mDL".to_string(),
        namespaces: BTreeMap::new(),
        issuer_signed: MdocIssuerSigned::default(),
    };
    assert!(require_mdoc_element(&document, "org.iso.18013.5.1", "family_name").is_err());
}

#[test]
fn mdoc_cbor_round_trip() {
    let mut ns = MdocNamespace::new();
    ns.insert(MdocDataElement {
        identifier: "family_name".to_string(),
        value: MdocDataElementValue::Text("Doe".to_string()),
    });
    ns.insert(MdocDataElement {
        identifier: "age".to_string(),
        value: MdocDataElementValue::Integer(35),
    });
    let mut namespaces = BTreeMap::new();
    namespaces.insert("org.iso.18013.5.1".to_string(), ns);
    let doc = build_mdoc_document(
        "org.iso.18013.5.1.mDL",
        namespaces,
        MdocIssuerSigned::default(),
    );
    let encoded = encode_mdoc_document(&doc).unwrap();
    let decoded = decode_mdoc_document(&encoded).unwrap();
    assert_eq!(decoded.doc_type, "org.iso.18013.5.1.mDL");
    let ns = decoded.namespaces.get("org.iso.18013.5.1").unwrap();
    assert_eq!(ns.get("family_name").unwrap().value.as_text(), Some("Doe"));
    assert_eq!(
        ns.get("age").unwrap().value,
        MdocDataElementValue::Integer(35)
    );
}
