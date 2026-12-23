use super::*;

#[test]
fn radius_udp_duplicate_cache_defaults_when_omitted_or_partial() {
    for (settings, max_entries) in [
        ("{}", 256),
        (r#"{"radius_udp_duplicate_cache":{"max_entries":12}}"#, 12),
    ] {
        let aaa: NetworkAaaProtocolConfig = serde_json::from_str(settings).unwrap();
        assert_eq!(
            aaa.radius_udp_duplicate_cache,
            RadiusUdpDuplicateCacheConfig {
                max_entries,
                ttl_seconds: 5
            }
        );
    }
}

#[test]
fn radius_udp_duplicate_cache_validates_only_when_udp_is_enabled() {
    let mut config = minimal_config();
    for (field, value) in [
        ("max_entries", 0),
        ("ttl_seconds", 0),
        ("ttl_seconds", u64::MAX),
    ] {
        config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
            "radius_tls": true,
            "radius_tls_client_fingerprints": ["ab".repeat(32)],
            "radius_udp_duplicate_cache": {field: value},
        }))
        .unwrap();
        config.validate().unwrap();
        config.realms[0].protocols.network_aaa.radius = true;
        let error = config.validate().unwrap_err().message();
        assert!(
            error.contains(&format!(
                "realm corp protocols.network_aaa.radius_udp_duplicate_cache.{field}"
            )),
            "{error}"
        );
    }
}
