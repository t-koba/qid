use super::*;

#[test]
fn config_loader_merges_includes_before_parent_and_later_config_overrides() {
    let base = temp_config_path("base.yaml");
    let overlay = base.with_file_name("overlay.yaml");
    let second = base.with_file_name("second.yaml");
    std::fs::write(
        &base,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write base config");
    std::fs::write(
        &overlay,
        r#"
include:
  - base.yaml
server:
  listen: "127.0.0.1:9443"
"#,
    )
    .expect("write overlay config");
    std::fs::write(
        &second,
        r#"
server:
  listen: "127.0.0.1:10443"
"#,
    )
    .expect("write second config");

    let config = QidConfig::from_files([overlay, second]).expect("merged config");

    assert_eq!(config.server.listen, "127.0.0.1:10443");
    assert_eq!(config.realms[0].id, "corp");
}

#[test]
fn config_loader_rejects_include_cycles() {
    let first = temp_config_path("first.yaml");
    let second = first.with_file_name("second.yaml");
    std::fs::write(
        &first,
        r#"
include:
  - second.yaml
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write first config");
    std::fs::write(
        &second,
        r#"
include:
  - first.yaml
"#,
    )
    .expect("write second config");

    let err = QidConfig::from_file(first.to_str().expect("temp path utf-8")).unwrap_err();

    assert!(err.message().contains("include cycle"));
}
