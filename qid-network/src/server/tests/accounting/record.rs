use super::*;

#[test]
fn radius_accounting_record_extracts_fields() {
    use crate::radius_attrs;
    let attributes = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_SESSION_ID,
            value: b"sess-123",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"first-proxy",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"second-proxy",
        },
        RadiusAttribute {
            kind: attrs::REPLY_MESSAGE,
            value: b"unrelated",
        },
        RadiusAttribute {
            kind: 46,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
    ];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
    assert_eq!(record.acct_session_id.as_deref(), Some("sess-123"));
    assert_eq!(record.proxy_state_count, 2);
    assert_eq!(record.attribute_count, 8);
    // Every request attribute survives verbatim, in wire order.
    assert_eq!(
        record.attributes,
        vec![
            (attrs::USER_NAME, b"alice".to_vec()),
            (radius_attrs::ACCT_STATUS_TYPE, vec![0, 0, 0, 2]),
            (radius_attrs::ACCT_SESSION_ID, b"sess-123".to_vec()),
            (attrs::PROXY_STATE, b"first-proxy".to_vec()),
            (attrs::PROXY_STATE, b"second-proxy".to_vec()),
            (attrs::REPLY_MESSAGE, b"unrelated".to_vec()),
            (46u8, vec![0, 0, 0, 90]),
            (radius_attrs::ACCT_INPUT_OCTETS, vec![0, 0, 16, 0]),
        ]
    );
    // Two Stop records differing only in usage values stay distinct.
    let mut varied = attributes.clone();
    varied[6] = RadiusAttribute {
        kind: 46,
        value: &[0, 0, 0, 91],
    };
    let varied_record = radius_accounting_record(&varied);
    assert_ne!(record, varied_record);
    // First occurrence wins for singular fields.
    let duplicates = vec![
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"bob",
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 2],
        },
        RadiusAttribute {
            kind: radius_attrs::ACCT_STATUS_TYPE,
            value: &[0, 0, 0, 1],
        },
    ];
    let record = radius_accounting_record(&duplicates);
    assert_eq!(record.user_name.as_deref(), Some("alice"));
    assert_eq!(record.acct_status_type, Some(2));
}

#[test]
fn accounting_log_rendering_redacts_opaque_attributes() {
    let record = radius_accounting_record(&[
        RadiusAttribute {
            kind: attrs::USER_NAME,
            value: b"alice",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_SESSION_TIME,
            value: &[0, 0, 0, 90],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_OCTETS,
            value: &[0, 0, 16, 0],
        },
        // Class (25) carrying a bearer-style token, a vendor-specific
        // attribute (26), and Proxy-State (33): opaque bytes must not
        // reach the rendered log form.
        RadiusAttribute {
            kind: 25,
            value: b"secret-token",
        },
        RadiusAttribute {
            kind: 26,
            value: b"vendor-bytes",
        },
        RadiusAttribute {
            kind: attrs::PROXY_STATE,
            value: b"proxysecret",
        },
        // High-order counters (RFC 2869): Input-Octets wraps at 4 GiB;
        // Gigawords carries the high 32 bits and is a plain numeric
        // accounting field, not opaque data.
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_INPUT_GIGAWORDS,
            value: &[0, 0, 0, 1],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::ACCT_OUTPUT_GIGAWORDS,
            value: &[0, 0, 0, 2],
        },
        // RFC 2868 tagged tunnels: Tunnel-Type tag 1 (L2TP) value 3;
        // Tunnel-Client-Endpoint tag 1 + address text.
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_TYPE,
            value: &[1, 0, 0, 3],
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_CLIENT_ENDPOINT,
            value: b"\x01192.0.0.1",
        },
        RadiusAttribute {
            kind: crate::radius_attrs::TUNNEL_SERVER_ENDPOINT,
            value: b"192.0.0.2",
        },
    ]);
    let rendered = rendered_accounting_attributes(&record);
    let joined = format!("{rendered:?}");
    assert!(
        !joined.contains("secret"),
        "Class bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("vendor"),
        "VSA bytes must be redacted: {joined}"
    );
    assert!(
        !joined.contains("proxysecret"),
        "Proxy-State bytes must be redacted: {joined}"
    );
    assert!(
        rendered.contains(&(46, "90".to_string())),
        "session time renders decimal: {rendered:?}"
    );
    assert!(
        rendered.contains(&(42, "4096".to_string())),
        "octet counter renders decimal: {rendered:?}"
    );
    assert!(rendered.contains(&(1, "alice".to_string())));
    assert!(rendered.contains(&(25, "<redacted 12 bytes>".to_string())));
    assert!(rendered.contains(&(33, "<redacted 11 bytes>".to_string())));
    assert!(
        rendered.contains(&(52, "1".to_string())),
        "input gigawords renders decimal, not redacted: {rendered:?}"
    );
    assert!(rendered.contains(&(53, "2".to_string())));
    assert!(
        rendered.contains(&(64, "tag=1:3".to_string())),
        "tagged Tunnel-Type renders tag and 3-byte value: {rendered:?}"
    );
    assert!(
        rendered.contains(&(66, "tag=1:192.0.0.1".to_string())),
        "tagged endpoint renders tag and address: {rendered:?}"
    );
    assert!(rendered.contains(&(67, "192.0.0.2".to_string())));
    // The record itself still retains the verbatim bytes in-process.
    assert_eq!(record.attributes[3].1, b"secret-token");
}

#[test]
fn radius_accounting_record_absent_fields_are_none() {
    use crate::radius_attrs;
    let attributes = vec![RadiusAttribute {
        kind: attrs::REPLY_MESSAGE,
        value: b"unrelated",
    }];
    let record = radius_accounting_record(&attributes);
    assert_eq!(record.user_name, None);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.acct_session_id, None);
    assert_eq!(record.proxy_state_count, 0);
    assert_eq!(record.attribute_count, 1);
    // Truncated Acct-Status-Type carries no status value.
    let truncated = vec![RadiusAttribute {
        kind: radius_attrs::ACCT_STATUS_TYPE,
        value: &[0, 2],
    }];
    let record = radius_accounting_record(&truncated);
    assert_eq!(record.acct_status_type, None);
    assert_eq!(record.attribute_count, 1);
}
