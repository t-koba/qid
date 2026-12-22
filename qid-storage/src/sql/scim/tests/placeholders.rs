#[test]
fn scim_resource_id_batch_uses_portable_positional_placeholders() {
    assert_eq!(
        super::super::scim_id_batch_statement("scim_users", 3),
        "SELECT * FROM scim_users WHERE realm_id = $1 AND id IN ($2, $3, $4)"
    );
}
