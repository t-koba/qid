use super::*;

#[test]
fn rejects_invalid_construction_inputs() {
    let fx = fixture();
    let identity = tls_pok::imported_identity(&fx.client_spki).unwrap();
    for (suite, share, spki, psk) in [
        (
            0x1302,
            fx.client_share.as_slice(),
            fx.client_spki.as_slice(),
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            &fx.server_share,
            fx.client_spki.as_slice(),
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            fx.client_share.as_slice(),
            &fx.server_spki,
            fx.imported_psk.as_slice(),
        ),
        (
            AES_128_GCM_SHA256,
            fx.client_share.as_slice(),
            fx.client_spki.as_slice(),
            &[0x00; 16],
        ),
    ] {
        assert!(
            ClientHandshake::new(
                ClientHandshakeParams {
                    random: [0x01; 32],
                    legacy_session_id: SESSION_ID,
                    cipher_suite: suite,
                    ecdhe_secret: &fx.client_ecdhe,
                    key_share: share,
                    client_spki: spki,
                    imported_identity: &identity,
                    imported_psk: psk,
                },
                &fx.server_spki,
            )
            .is_err()
        );
    }
    assert!(
        ClientHandshake::new(
            ClientHandshakeParams {
                random: [0x01; 32],
                legacy_session_id: SESSION_ID,
                cipher_suite: AES_128_GCM_SHA256,
                ecdhe_secret: &fx.client_ecdhe,
                key_share: &fx.client_share,
                client_spki: &fx.client_spki,
                imported_identity: &identity,
                imported_psk: &fx.imported_psk,
            },
            b"not a P-256 SPKI",
        )
        .is_err()
    );
}
