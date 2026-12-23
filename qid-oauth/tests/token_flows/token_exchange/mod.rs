use super::common::*;

fn exchange_subject_form(subject_token: &str, scope: Option<&str>) -> String {
    let mut form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
        urlencoding::encode(subject_token)
    );
    if let Some(scope) = scope {
        form.push_str(&format!("&scope={scope}"));
    }
    form
}

fn exchange_jwt_subject_form(assertion: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}",
        urlencoding::encode(assertion)
    )
}

async fn mint_dpop_bound_subject(app: Router, token_path: &str, proof: &str) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri(token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

mod actor;
mod dpop;
mod scopes_audience;
mod subject_binding;
