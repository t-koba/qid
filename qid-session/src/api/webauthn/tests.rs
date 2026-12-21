use super::{accept_webauthn_assertion, webauthn_session_amr};
use qid_storage::{CredentialRepository, FileRepository};

#[test]
fn webauthn_session_amr_marks_method_without_hardware_claim() {
    // The provider copies session AMR into ID token claims, so this is a
    // public assurance assertion: attestation-none credentials must not
    // acquire `hwk` (or `swk`) on their way to tokens, while keeping the
    // `webauthn` marker that risk and step-up checks recognise.
    let amr = webauthn_session_amr();
    assert!(
        amr.iter().any(|method| method == "webauthn"),
        "webauthn sessions must keep their recognised method marker: {amr:?}"
    );
    assert!(
        !amr.iter().any(|method| method == "hwk" || method == "swk"),
        "unclassified credential claims hardware assurance: {amr:?}"
    );
}

#[tokio::test]
async fn deleted_credential_cannot_pass_pre_session_counter_gate() {
    let directory = tempfile::tempdir().expect("create temporary repository directory");
    let path = directory.path().join("credentials.json");
    let repo = FileRepository::new(path.to_str().expect("UTF-8 test path"))
        .await
        .expect("create file repository");
    let credential = qid_core::models::WebAuthnCredential {
        id: "credential-record".to_string(),
        user_id: "alice".to_string(),
        credential_id: vec![1, 2, 3],
        public_key: vec![4, 5, 6],
        counter: 0,
        aaguid: vec![0; 16],
        device_name: None,
        created_at: 1,
    };
    repo.store_webauthn_credential(&credential)
        .await
        .expect("store WebAuthn credential");
    let stale_credentials = repo
        .get_webauthn_credentials("alice")
        .await
        .expect("read WebAuthn credential snapshot");
    repo.delete_webauthn_credential("alice", &credential.id)
        .await
        .expect("delete WebAuthn credential");

    let result = accept_webauthn_assertion(
        &repo,
        "alice",
        &stale_credentials,
        &crate::webauthn::WebAuthnAuthOutcome {
            credential_id: credential.credential_id,
            counter: 1,
        },
    )
    .await;
    assert!(result.is_err(), "deleted credential must not be accepted");
}
