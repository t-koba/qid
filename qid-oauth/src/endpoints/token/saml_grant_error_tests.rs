use super::*;

#[test]
fn normalization_preserves_decryption_budget_rejection() {
    let limited = QidError::AttemptBudgetSpent {
        message: "SAML decrypt budget exhausted".to_string(),
    };
    assert!(matches!(
        normalize_saml_assertion_error(limited),
        QidError::AttemptBudgetSpent { .. }
    ));
}
