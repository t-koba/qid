use super::*;
use axum::http::StatusCode;
use qid_core::util::now_seconds;

#[tokio::test]
async fn hr_route_requires_session_stepup_roles_and_tenant_bound_configured_provider() {
    let f = Fixture::new(false, |c| {
        let mut other = c.realms[0].clone();
        other.id = "other".into();
        other.issuer = "https://id.example.com/other".into();
        other.tenant_id = Some("another-tenant".into());
        c.realms.push(other);
    })
    .await;
    let raw = body(1, vec![]);
    for session in [None, Some("invalid")] {
        assert_eq!(
            f.call(
                "/directory/v1/providers/hr/hr?realm=test",
                raw.clone(),
                session
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        f.call(
            "/directory/v1/providers/hr/hr",
            raw.clone(),
            Some(&f.session)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "multi-realm request must select realm"
    );
    assert_eq!(
        f.call(
            "/directory/v1/providers/hr/hr?realm=other",
            raw.clone(),
            Some(&f.session)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "path provider does not authorize another tenant"
    );
    assert_eq!(
        f.call(
            "/directory/v1/providers/absent/hr?realm=test",
            raw.clone(),
            Some(&f.session)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        f.call(
            "/directory/v1/providers/hr/hr?realm=absent",
            raw.clone(),
            Some(&f.session)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let mut elevation = f
        .state
        .repo
        .get_admin_elevation(&f.session)
        .await
        .unwrap()
        .unwrap();
    elevation.id = "expired".into();
    elevation.elevation_expires_at = 1;
    f.state
        .repo
        .store_admin_elevation(&elevation)
        .await
        .unwrap();
    assert_eq!(
        f.call(
            "/directory/v1/providers/hr/hr?realm=test",
            raw.clone(),
            Some("expired")
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    elevation.id = "weak".into();
    elevation.elevation_expires_at = now_seconds() + 300;
    elevation.acr = None;
    elevation.amr = vec!["pwd".into()];
    f.state
        .repo
        .store_admin_elevation(&elevation)
        .await
        .unwrap();
    assert_eq!(
        f.call(
            "/directory/v1/providers/hr/hr?realm=test",
            raw,
            Some("weak")
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let mut admin = f
        .state
        .repo
        .get_admin_by_id("admin")
        .await
        .unwrap()
        .unwrap();
    admin.roles = vec![];
    f.state.repo.upsert_admin(&admin).await.unwrap();
    assert_eq!(f.post(&body(1, vec![])).await.0, StatusCode::UNAUTHORIZED);
    f.assert_empty().await;
    f.close().await;
    for mode in 0..4 {
        let f = Fixture::new(false, |c| match mode {
            0 => c.realms[0].protocols.directory.enabled = false,
            1 => c.realms[0].protocols.directory.providers[0].enabled = false,
            2 => c.realms[0].protocols.directory.providers[0].provider_type = "ldap".into(),
            _ => c.realms[0].tenant_id = None,
        })
        .await;
        let status = f.post(&body(1, vec![])).await.0;
        assert_eq!(
            status,
            if mode == 3 {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            }
        );
        f.assert_empty().await;
        f.close().await;
    }
}
