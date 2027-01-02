use super::*;
use std::path::Path;

#[test]
fn local_dev_passkey_origin_matches_the_built_in_admin_origin() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/01-getting-started/local-dev.yaml");
    let config = QidConfig::from_file(path.to_str().expect("sample path is UTF-8"))
        .expect("local-dev config sample must load");
    assert_eq!(config.server.public_base_url, "http://localhost:8080");
    let realm = config
        .realms
        .iter()
        .find(|realm| realm.id == "dev")
        .expect("local-dev sample must include the dev realm");

    assert_eq!(
        realm.authentication.passkeys.rp_id.as_deref(),
        Some("localhost")
    );
    assert_eq!(
        realm.authentication.passkeys.rp_origin.as_deref(),
        Some(config.server.public_base_url.as_str())
    );
}
