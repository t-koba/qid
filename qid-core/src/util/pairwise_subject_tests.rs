use super::compute_pairwise_sub;

const SECRET_A: &[u8] = b"0123456789abcdef0123456789abcdef";
const SECRET_B: &[u8] = b"fedcba9876543210fedcba9876543210";
const ISSUER: &str = "https://id.example.com/realms/corp";

fn sub(user: &str, sector: &str, issuer: &str, secret: &[u8]) -> String {
    compute_pairwise_sub(user, sector, issuer, secret)
}

#[test]
fn pairwise_subject_is_stable_and_bound_to_secret_user_sector_and_issuer() {
    let ppid = sub("alice", "rp.example.com", ISSUER, SECRET_A);
    assert_eq!(ppid, sub("alice", "rp.example.com", ISSUER, SECRET_A));
    assert_eq!(ppid.len(), 22);
    assert!(
        ppid.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );

    assert_ne!(ppid, sub("alice", "rp.example.com", ISSUER, SECRET_B));
    assert_ne!(ppid, sub("bob", "rp.example.com", ISSUER, SECRET_A));
    assert_ne!(ppid, sub("alice", "other.example.com", ISSUER, SECRET_A));
    assert_ne!(
        ppid,
        sub(
            "alice",
            "rp.example.com",
            "https://id.example.com/realms/other",
            SECRET_A
        )
    );
}
