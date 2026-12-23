use super::*;

#[test]
fn rejects_wrong_client_signature_and_runs_to_completion() {
    let fx = fixture();
    let mut client = client(&fx);
    advance_to_client_certificate(&fx, &mut client);
    client.client_certificate().unwrap();
    let content = client.client_certificate_verify_content().unwrap();
    assert_eq!(
        client.client_certificate_verify(&signature(&[0x77; 32], &content)),
        Err(Error::Signature)
    );
    assert_eq!(
        client.client_certificate_verify(&[0x30, 0x00]),
        Err(Error::Signature)
    );
    let der = signature(&fx.client_bsk, &content);
    client.client_certificate_verify(&der).unwrap();
    assert_eq!(
        client.client_certificate_verify(&der),
        Err(Error::UnexpectedMessage)
    );
    client.client_finished().unwrap();
    assert_eq!(client.client_finished(), Err(Error::UnexpectedMessage));
    assert_eq!(
        client.client_certificate_verify_content(),
        Err(Error::UnexpectedMessage)
    );
}
