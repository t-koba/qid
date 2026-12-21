use super::*;
use qid_core::error::QidError;

#[test]
fn bulk_backend_errors_keep_status_and_redact_internal_details() {
    let cases = [
        (
            WriteError::Other(QidError::Storage {
                message: "private database endpoint".to_string(),
            }),
            "503",
            "SCIM service temporarily unavailable",
        ),
        (
            WriteError::Other(QidError::Internal {
                message: "private signing state".to_string(),
            }),
            "500",
            "SCIM request could not be completed",
        ),
    ];

    for (error, status, detail) in cases {
        let result = bulk_write_error(Some("PATCH"), Some("entry-1".to_string()), error);
        assert_eq!(result["status"], status);
        assert_eq!(result["bulkId"], "entry-1");
        assert_eq!(result["response"]["status"], status);
        assert_eq!(
            result["response"]["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(result["response"]["detail"], detail);
        assert!(!result.to_string().contains("private"));
    }
}

#[test]
fn bulk_protocol_errors_keep_their_detail_and_scim_type() {
    let result = bulk_write_error(Some("PATCH"), None, WriteError::NoTarget);
    assert_eq!(result["status"], "400");
    assert_eq!(
        result["response"]["detail"],
        "SCIM PATCH value path matched no records"
    );
    assert_eq!(result["response"]["scimType"], "noTarget");
}
