use super::*;

mod authentication;
mod delivery;
mod email;
mod expiry;
mod logging;
mod proof;
mod registration;
mod revocation;

const START: &str = "/api/v1/corp/auth/password/push/registrations/start";
const FINISH: &str = "/api/v1/corp/auth/password/push/registrations/finish";
const REVOKE: &str = "/api/v1/corp/auth/password/push/registrations/revoke";
const DEST: &str = "private-account-device-destination";

fn start_body(key: &signature::EcdsaKeyPair) -> JsonValue {
    let p = key.public_key().as_ref();
    json!({"destination": DEST, "device_name": "Test Phone",
        "device_platform": "android", "public_jwk": {
        "kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(&p[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&p[33..]),
    }})
}
async fn password_cookie(f: &Fixture) -> String {
    let response = login(f).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .into()
}
async fn session(f: &Fixture, user: &str, realm: &str, amr: &[&str], age: u64) -> String {
    // Trusted persisted sessions, not request AMR. Password bootstrap and TOTP
    // positive paths below also exercise actual authentication endpoints.
    if realm != "corp"
        && f.state
            .repo
            .get_realm_issuer(&realm.into())
            .await
            .unwrap()
            .is_none()
    {
        f.state
            .repo
            .create_realm(
                &"tenant-1".into(),
                &realm.into(),
                "https://other.example.com",
                None,
            )
            .await
            .unwrap();
    }
    if f.state.repo.get_user_by_id(user).await.unwrap().is_none() {
        f.state
            .repo
            .create_user(&User {
                id: user.into(),
                realm_id: realm.into(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
    }
    let now = util::now_seconds();
    let sid = format!("sid_{}", ulid::Ulid::new());
    f.state
        .repo
        .create_session(&Session {
            id: sid.clone(),
            user_id: user.into(),
            realm_id: realm.into(),
            auth_time: now - age,
            acr: Some("untrusted-acr-is-not-enough".into()),
            amr: amr.iter().map(|s| s.to_string()).collect(),
            idle_expires_at: now + 1000,
            absolute_expires_at: now + 2000,
            revoked: false,
            created_at: now - age,
            cnf: None,
        })
        .await
        .unwrap();
    format!(
        "{}={sid}",
        f.state.plan.realms[0].browser_session.cookie_name
    )
}

async fn begin(
    f: &Fixture,
    cookie: &str,
    key: &signature::EcdsaKeyPair,
) -> (PushRegistrationChallenge, String) {
    let response = post(f, START, Some(cookie), start_body(key)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let json = body(response).await;
    assert_eq!(json.as_object().unwrap().len(), 2);
    let id = json["registration_id"].as_str().unwrap();
    let c = f
        .state
        .repo
        .get_push_registration(&"corp".into(), "user-1", id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        f.state
            .repo
            .get_push_authenticator(&"corp".into(), "user-1", id)
            .await
            .unwrap()
            .is_none()
    );
    let delivery = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(delivery.channel, NotificationChannel::Push);
    assert_eq!(delivery.recipient, DEST);
    assert_eq!(delivery.data_json["registration_id"], id);
    assert_eq!(delivery.data_json["purpose"], "registration");
    let nonce = delivery.data_json["nonce"].as_str().unwrap().to_owned();
    assert!(!json.to_string().contains(DEST));
    assert!(!json.to_string().contains(&nonce));
    assert_eq!(c.nonce_verifier, util::sha256_hex(nonce.as_bytes()));
    (c, nonce)
}
fn finish_body(
    c: &PushRegistrationChallenge,
    nonce: &str,
    key: &signature::EcdsaKeyPair,
) -> JsonValue {
    json!({"registration_id": c.authenticator.id, "nonce": nonce,
        "proof": URL_SAFE_NO_PAD.encode(sign(key, qid_mfa::push::registration_payload(c, nonce).unwrap()))})
}
async fn rejected(response: Response, nonce: Option<&str>) {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let text = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for secret in [
        DEST,
        "sensitive provider diagnostic",
        nonce.unwrap_or("must-not-be-present"),
    ] {
        assert!(!text.contains(secret), "secret in response");
    }
}
async fn attempts(f: &Fixture, c: &PushRegistrationChallenge) -> u32 {
    f.state
        .repo
        .get_push_registration(&"corp".into(), "user-1", &c.authenticator.id)
        .await
        .unwrap()
        .unwrap()
        .attempt_count
}
async fn totp(f: &Fixture, enabled: bool) {
    f.state
        .repo
        .store_totp_credential(&TotpCredential {
            id: "totp".into(),
            user_id: "user-1".into(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: "SHA1".into(),
            digits: 6,
            period: 30,
            enabled,
            last_used_step: None,
            created_at: util::now_seconds() - 1000,
        })
        .await
        .unwrap();
}
