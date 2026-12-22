use super::*;

#[tokio::test]
async fn no_registration_keeps_ordinary_password_login_without_push_configuration() {
    let f = fixture(false, false, false).await;
    let response = login(&f).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("HttpOnly; Secure")
    );
    let json = body(response).await;
    let sid = json["session"].as_str().unwrap();
    assert_eq!(
        f.state.repo.get_session(sid).await.unwrap().unwrap().amr,
        ["pwd"]
    );
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}
