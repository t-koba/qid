use super::*;

fn transaction_case(credential_ids: &[&str]) -> HaipTransactionData {
    HaipTransactionData {
        type_: "haip.transaction".to_string(),
        credential_ids: credential_ids.iter().map(|id| id.to_string()).collect(),
        nonce: "n".to_string(),
        timestamp: 1,
        reader_pubkey_fingerprint: "fp".to_string(),
        hash_algorithm: "sha-256".to_string(),
    }
}

#[test]
fn transaction_hash_is_deterministic() {
    let data = transaction_case(&["urn:uuid:1"]);
    assert_eq!(data.compute_hash().unwrap(), data.compute_hash().unwrap());
}

#[test]
fn transaction_hash_distinguishes_credential_id_splits() {
    let first = transaction_case(&["ab", "c"]);
    let second = transaction_case(&["a", "bc"]);
    assert_ne!(
        first.compute_hash().unwrap(),
        second.compute_hash().unwrap()
    );
    // The ambiguous pair must not validate against each other's hash.
    let first_hash = first.compute_hash().unwrap();
    let err = validate_haip_transaction_data(&second, &first_hash, "fp").unwrap_err();
    assert!(err.to_string().contains("hash mismatch"));
}

#[test]
fn transaction_hash_rejects_unsupported_algorithm() {
    let mut data = transaction_case(&["urn:uuid:1"]);
    data.hash_algorithm = "sha-512".to_string();
    let err = data.compute_hash().unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported HAIP transaction hash algorithm")
    );
    let err = validate_haip_transaction_data(&data, "whatever", "fp").unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported HAIP transaction hash algorithm")
    );
}
