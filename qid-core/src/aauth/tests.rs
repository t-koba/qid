use super::pairwise_subject_for_issuer;

const SECRET_A: &[u8] = b"0123456789abcdef0123456789abcdef";
const SECRET_B: &[u8] = b"fedcba9876543210fedcba9876543210";

#[test]
fn issuer_scoped_subject_is_stable_and_fixed_length() {
    let first = pairwise_subject_for_issuer(
        SECRET_A,
        "https://ps.example.com",
        "alice",
        "https://api.example.com",
    )
    .unwrap();
    let second = pairwise_subject_for_issuer(
        SECRET_A,
        "https://ps.example.com",
        "alice",
        "https://api.example.com",
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.len(), 43);
    assert!(
        first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    );
}

#[test]
fn issuer_scoped_subject_binds_issuer_person_resource_and_secret() {
    let base = pairwise_subject_for_issuer(
        SECRET_A,
        "https://ps.example.com",
        "alice",
        "https://api.example.com",
    )
    .unwrap();
    // Same secret, person and audience but a different issuer derive differently.
    assert_ne!(
        base,
        pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps-other.example.com",
            "alice",
            "https://api.example.com",
        )
        .unwrap()
    );
    assert_ne!(
        base,
        pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "bob",
            "https://api.example.com",
        )
        .unwrap()
    );
    assert_ne!(
        base,
        pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "alice",
            "https://other.example.com",
        )
        .unwrap()
    );
    assert_ne!(
        base,
        pairwise_subject_for_issuer(
            SECRET_B,
            "https://ps.example.com",
            "alice",
            "https://api.example.com",
        )
        .unwrap()
    );
}

#[test]
fn issuer_scoped_subject_has_no_field_split_ambiguity() {
    let left = pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "ab", "cd").unwrap();
    let right =
        pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "a", "bcd").unwrap();
    assert_ne!(left, right);
    let left = pairwise_subject_for_issuer(SECRET_A, "ab", "cd", "ef").unwrap();
    let right = pairwise_subject_for_issuer(SECRET_A, "a", "bcd", "ef").unwrap();
    assert_ne!(left, right);
}

#[test]
fn issuer_scoped_subject_refuses_short_key_and_empty_inputs() {
    assert_eq!(
        pairwise_subject_for_issuer(
            b"short",
            "https://ps.example.com",
            "alice",
            "https://api.example.com"
        ),
        None
    );
    assert_eq!(
        pairwise_subject_for_issuer(SECRET_A, "", "alice", "https://api.example.com"),
        None
    );
    assert_eq!(
        pairwise_subject_for_issuer(
            SECRET_A,
            "https://ps.example.com",
            "",
            "https://api.example.com"
        ),
        None
    );
    assert_eq!(
        pairwise_subject_for_issuer(SECRET_A, "https://ps.example.com", "alice", ""),
        None
    );
}
