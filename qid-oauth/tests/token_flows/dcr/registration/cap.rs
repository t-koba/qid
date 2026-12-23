use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_open_cap_returns_conflict_but_protected_still_succeeds() {
    // The shared fixture pre-seeds the realm, so size the cap from the live
    // count: two more tokenless registrations fit, the third does not.
    let (_, _, probe) = setup_with_config(dcr_open_config()).await;
    let seeded = probe
        .repo
        .list_clients(&RealmId::from("test"))
        .await
        .unwrap()
        .len();
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .open_registration_max_clients = std::num::NonZeroUsize::new(seeded + 2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for id in ["open-cap-one", "open-cap-two"] {
        assert_eq!(
            dcr_register(&app, path, None, &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    let refused = dcr_register(&app, path, None, &dcr_metadata("open-cap-three")).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert!(
        json_body(refused).await["error"]
            .as_str()
            .unwrap()
            .contains("open registration limit"),
        "conflict must report admission exhaustion"
    );
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), "open-cap-three")
            .await
            .unwrap()
            .is_none(),
        "a capped registration must not persist"
    );
    // Protected (IAT) registration is not admission-controlled by the open cap.
    let token = dcr_iat(&state, "open-cap-iat");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &dcr_metadata("open-cap-protected")
        )
        .await
        .status(),
        StatusCode::OK
    );
}
