use qid_core::config::SamlServiceProviderConfig;

fn sp_with_formats(formats: &[&str]) -> SamlServiceProviderConfig {
    SamlServiceProviderConfig {
        entity_id: "https://sp.example".to_string(),
        acs_url: "https://sp.example/acs".to_string(),
        name_id_formats: formats.iter().map(|format| (*format).to_string()).collect(),
        ..Default::default()
    }
}

#[test]
fn metadata_advertises_formats_the_realm_can_issue() {
    let secret = qid_core::config::PairwiseSubjectSecret::new("0123456789abcdef0123456789abcdef");
    let persistent_sp = sp_with_formats(&[super::PERSISTENT_NAME_ID_FORMAT]);
    assert_eq!(
        super::metadata_name_id_formats(&[], Some(&secret)),
        vec![super::EMAIL_NAME_ID_FORMAT]
    );
    assert_eq!(
        super::metadata_name_id_formats(
            &[sp_with_formats(&[super::EMAIL_NAME_ID_FORMAT])],
            Some(&secret)
        ),
        vec![super::EMAIL_NAME_ID_FORMAT]
    );
    // Without a usable secret the realm cannot issue a pairwise NameID.
    assert_eq!(
        super::metadata_name_id_formats(std::slice::from_ref(&persistent_sp), None),
        vec![super::EMAIL_NAME_ID_FORMAT]
    );
    let short_secret = qid_core::config::PairwiseSubjectSecret::new("too-short");
    assert_eq!(
        super::metadata_name_id_formats(std::slice::from_ref(&persistent_sp), Some(&short_secret)),
        vec![super::EMAIL_NAME_ID_FORMAT]
    );
    assert_eq!(
        super::metadata_name_id_formats(&[persistent_sp], Some(&secret)),
        vec![
            super::EMAIL_NAME_ID_FORMAT,
            super::PERSISTENT_NAME_ID_FORMAT
        ]
    );
    assert_eq!(
        super::metadata_name_id_formats(
            &[
                sp_with_formats(&[super::EMAIL_NAME_ID_FORMAT]),
                sp_with_formats(&[super::PERSISTENT_NAME_ID_FORMAT]),
            ],
            Some(&secret)
        ),
        vec![
            super::EMAIL_NAME_ID_FORMAT,
            super::PERSISTENT_NAME_ID_FORMAT
        ]
    );
}

pub(super) use qid_core::test_helpers::TestSigner;
