use qid_core::{
    error::{QidError, QidResult},
    models::User,
};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn vc_subject_id(issuer: &str, user_id: &str) -> String {
    format!(
        "{}/subjects/{}",
        issuer.trim_end_matches('/'),
        qid_core::util::base64_url_encode(user_id.as_bytes())
    )
}

pub fn credential_claims_for_user(
    user: &User,
    requested_claims: &[String],
) -> QidResult<BTreeMap<String, Value>> {
    let mut claims = BTreeMap::new();
    for claim in requested_claims {
        match claim.as_str() {
            "sub" => {
                claims.insert("sub".to_string(), Value::String(user.id.clone()));
            }
            "email" => {
                if let Some(email) = &user.email {
                    claims.insert("email".to_string(), Value::String(email.clone()));
                    claims.insert(
                        "email_verified".to_string(),
                        Value::Bool(user.email_verified),
                    );
                }
            }
            "name" => {
                if let Some(name) = &user.display_name {
                    claims.insert("name".to_string(), Value::String(name.clone()));
                }
            }
            unsupported => {
                return Err(QidError::BadRequest {
                    message: format!("unsupported credential claim: {unsupported}"),
                });
            }
        }
    }
    Ok(claims)
}
