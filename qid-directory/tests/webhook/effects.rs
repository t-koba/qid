use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn hr_route_orders_retries_and_never_reactivates_a_stale_joiner_on_both_backends() {
    for sql in [false, true] {
        let f = Fixture::new(sql, |_| {}).await;
        let response = f
            .app
            .clone()
            .oneshot(
                Request::get("/directory/v1/providers/hr?realm=test")
                    .header("x-qid-admin-session-id", &f.session)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let detail: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(detail["syncable"], false);
        assert_eq!(detail["webhook"]["max_records"], 2);
        assert!(detail.get("deactivate_missing").is_none());
        let (status, sync_error) = f
            .call(
                "/directory/v1/providers/hr/sync?realm=test",
                Body::empty(),
                Some(&f.session),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(
            sync_error["detail"]
                .as_str()
                .unwrap()
                .contains("inbound webhook")
        );
        assert!(
            !sync_error["detail"]
                .as_str()
                .unwrap()
                .contains("qid-worker")
        );
        let response = f
            .app
            .clone()
            .oneshot(
                Request::get("/directory/v1/providers/hr/sync/status?realm=test")
                    .header("x-qid-admin-session-id", &f.session)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        let status_error: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert!(
            status_error["detail"]
                .as_str()
                .unwrap()
                .contains("inbound webhook")
        );
        let joiner = body(1, vec![record("employee", "joiner")]);
        let (status, result) = f.post(&joiner).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            result,
            json!({"sequence":1,"created":1,"updated":0,"deprovisioned":0,"replayed":false})
        );
        let (_, replay) = f.post(&joiner).await;
        assert_eq!(replay["replayed"], true);
        assert_eq!(replay["created"], 1);
        assert_eq!(
            f.post(&format!("{joiner} ")).await.0,
            StatusCode::CONFLICT,
            "digest covers exact bytes"
        );
        assert_eq!(f.post(&body(3, vec![])).await.0, StatusCode::CONFLICT);
        assert_eq!(f.post(&body(0, vec![])).await.0, StatusCode::CONFLICT);
        let leaver = body(2, vec![record("employee", "leaver")]);
        assert_eq!(f.post(&leaver).await.0, StatusCode::OK);
        assert_eq!(f.post(&joiner).await.0, StatusCode::CONFLICT);
        let users = f.state.repo.list_scim_users(&"test".into()).await.unwrap();
        assert_eq!(users.len(), 1);
        assert!(!users[0].active);
        assert!(users[0].deprovisioned_at.is_some());
        let receipt = f
            .state
            .repo
            .get_hr_receipt("test", "hr")
            .await
            .unwrap()
            .unwrap();
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert!(!encoded.contains("employee"));
        assert_eq!(
            receipt.digest,
            qid_core::util::sha256_hex(leaver.as_bytes())
        );
        f.close().await;
    }
}
