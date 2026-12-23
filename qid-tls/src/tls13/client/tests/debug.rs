use super::*;

#[test]
fn debug_output_redacts_secret_material() {
    let fx = fixture();
    let mut client = client(&fx);
    advance_to_client_certificate(&fx, &mut client);
    client.client_certificate().unwrap();
    let content = client.client_certificate_verify_content().unwrap();
    let der = signature(&fx.client_bsk, &content);
    client.client_certificate_verify(&der).unwrap();
    client.client_finished().unwrap();

    let params = ClientHandshakeParams {
        random: [0x5a; 32],
        legacy_session_id: SESSION_ID,
        cipher_suite: AES_128_GCM_SHA256,
        ecdhe_secret: &fx.client_ecdhe,
        key_share: &fx.client_share,
        client_spki: &fx.client_spki,
        imported_identity: &fx.identity,
        imported_psk: &fx.imported_psk,
    };
    let params_debug = format!("{params:?}");
    assert!(!params_debug.contains(&hex::encode(fx.client_ecdhe)));
    assert!(!params_debug.contains(&hex::encode(&fx.imported_psk[..])));
    let debug = format!("{client:?}");
    let secrets = client.application_secrets().unwrap();
    assert!(!debug.contains(&hex::encode(&fx.imported_psk[..])));
    assert!(!debug.contains(&hex::encode(&secrets.client[..])));
    assert!(!debug.contains(&hex::encode(&secrets.server[..])));
    assert_eq!(
        format!("{secrets:?}"),
        "ApplicationSecrets { client: [redacted], server: [redacted] }"
    );
}
