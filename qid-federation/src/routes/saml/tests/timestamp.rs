use super::*;

#[test]
fn saml_timestamp_parser_keeps_epoch_seconds_and_validates_rfc3339() {
    assert!(matches!(
        parse_saml_timestamp("1700000000"),
        Ok(1_700_000_000)
    ));
    assert!(matches!(
        parse_saml_timestamp("2024-02-29T23:59:59.123Z"),
        Ok(1_709_251_199)
    ));
    assert!(matches!(
        parse_saml_timestamp("2016-12-31T23:59:59Z"),
        Ok(1_483_228_799)
    ));
    assert!(matches!(
        parse_saml_timestamp("2017-01-01T00:00:00Z"),
        Ok(1_483_228_800)
    ));
    assert!(matches!(
        parse_saml_timestamp("2016-12-31T23:59:59.999999999Z"),
        Ok(1_483_228_799)
    ));

    for invalid in [
        "2026-02-30T00:00:00Z",
        "2026-01-01-extraT00:00:00Z",
        "2026-01-01T00:00:00:garbageZ",
        "2026-01-01T00:00:00.not-a-fractionZ",
        "2147483647-12-31T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2026-03-02T00:00:00+00:00",
        "2024-02-29T23:59:60Z",
        "2016-12-31T23:59:60Z",
        "2016-12-31T23:59:60.1Z",
        "2016-12-31T23:59:60.999999999Z",
    ] {
        assert!(
            parse_saml_timestamp(invalid).is_err(),
            "invalid timestamp must be rejected: {invalid}"
        );
    }
}
