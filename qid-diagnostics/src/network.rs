use super::*;

pub(crate) fn check_listen(config: &QidConfig) -> CheckItem {
    match config.server.listen.parse::<std::net::SocketAddr>() {
        Ok(_) => check_ok(
            "server.listen",
            format!("listen address: {}", config.server.listen),
        ),
        Err(e) => check_error("server.listen", format!("invalid socket address: {e}")),
    }
}

pub(crate) fn check_public_base_url(config: &QidConfig) -> CheckItem {
    match url::Url::parse(&config.server.public_base_url) {
        Ok(_) => check_ok(
            "server.public_base_url",
            format!("base URL: {}", config.server.public_base_url),
        ),
        Err(e) => check_error("server.public_base_url", format!("invalid URL: {e}")),
    }
}

pub(crate) fn check_metrics_listen(config: &QidConfig) -> CheckItem {
    match config
        .observability
        .metrics
        .listen
        .parse::<std::net::SocketAddr>()
    {
        Ok(addr) if addr.ip().is_unspecified() => check_warning(
            "metrics.listen",
            format!("metrics listener is bound to all interfaces: {addr}"),
        ),
        Ok(addr) => check_ok(
            "metrics.listen",
            format!("metrics listener address is valid: {addr}"),
        ),
        Err(err) => check_error(
            "metrics.listen",
            format!("metrics listener address is invalid: {err}"),
        ),
    }
}

/// Check remote signer configuration without probing external systems.
///
/// `qidc check` validates deployability of the configuration itself. KMS/HSM
/// reachability is a runtime concern: if a sample keeps a dummy endpoint, the
/// daemon should record signer access failures when it actually tries to use it.
pub(crate) fn check_remote_signer_configuration(config: &QidConfig) -> Vec<CheckItem> {
    config
        .crypto
        .keyrings
        .iter()
        .filter(|keyring| matches!(keyring.signer.r#type.as_str(), "kms" | "hsm" | "pkcs11"))
        .map(|keyring| {
            let uri = keyring.signer.uri.as_deref().unwrap_or("");
            let name = format!("remote_signer.{}", keyring.name);
            if uri.is_empty() {
                return check_error(
                    &name,
                    format!(
                        "{} keyring {} has no uri configured",
                        keyring.signer.r#type, keyring.name
                    ),
                );
            }
            check_ok(
                &name,
                format!(
                    "{} keyring {} uri is configured; signer access is verified at runtime",
                    keyring.signer.r#type, keyring.name
                ),
            )
        })
        .collect()
}

/// Run the same EAP-TLS material check for `qidc check` and daemon preflight.
pub(crate) fn check_eap_tls(config: &QidConfig) -> Vec<CheckItem> {
    config
        .realms
        .iter()
        .filter_map(|realm| {
            let name = format!("network_aaa.eap_tls.realm.{}", realm.id);
            let network_aaa = &realm.protocols.network_aaa;
            match qid_network::eap_tls::load_eap_tls_server_config(network_aaa, &realm.id) {
                Ok(None) => None,
                Ok(Some(_)) => {
                    let mut message = String::from(
                        "EAP-TLS material loaded; the built-in UDP RADIUS listener still rejects EAP requests",
                    );
                    for note in eap_tls_relaxed_policy_notes(network_aaa) {
                        message.push_str("; ");
                        message.push_str(note);
                    }
                    Some(check_warning(name, message))
                }
                Err(error) => Some(check_error(name, error.to_string())),
            }
        })
        .collect()
}

fn eap_tls_relaxed_policy_notes(
    config: &qid_core::config::NetworkAaaProtocolConfig,
) -> Vec<&'static str> {
    let mut notes = Vec::new();
    if config.eap_tls_client_revocation_mode
        == qid_core::config::EapTlsClientRevocationMode::Disabled
    {
        notes.push("client-certificate revocation checks are disabled");
    }
    if config.eap_tls_server_ocsp_mode == qid_core::config::EapTlsServerOcspMode::Optional {
        notes.push(
            "server OCSP stapling is optional; validating peers may reject an unstapled server",
        );
        if config.eap_tls_server_ocsp_response_path.is_none() {
            notes.push("no server OCSP staple is configured");
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_explicitly_relaxed_eap_tls_policy() {
        let config = qid_core::config::NetworkAaaProtocolConfig {
            eap_tls_client_revocation_mode: qid_core::config::EapTlsClientRevocationMode::Disabled,
            eap_tls_server_ocsp_mode: qid_core::config::EapTlsServerOcspMode::Optional,
            ..Default::default()
        };
        let notes = eap_tls_relaxed_policy_notes(&config);
        assert_eq!(notes.len(), 3);
        assert!(notes[0].contains("revocation checks are disabled"));
        assert!(notes[1].contains("server OCSP stapling is optional"));
        assert!(notes[2].contains("no server OCSP staple is configured"));
    }
}
