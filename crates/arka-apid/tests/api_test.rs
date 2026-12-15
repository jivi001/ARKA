use arka_apid::{build_router, ApiState};
use arka_core_types::clock::MockClock;
use arka_core_types::id::{CapabilityId, MissionId, OperatorId, TokenId};
use arka_core_types::subject::Subject;
use arka_crypto::provider::DevKeyProvider;
use arka_crypto::token::{SignedToken, TokenClaims};
use arka_kernel::{AuthenticationService, EmergencyStopService, MissionService};
use arka_storage_sqlite::SqliteStorage;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

async fn test_state() -> (ApiState, SignedToken) {
    let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
    let clock = Arc::new(MockClock::new(1_000));
    let keys = Arc::new(DevKeyProvider::new());
    let auth = Arc::new(AuthenticationService::new(keys.clone(), clock.clone()));
    let missions = Arc::new(MissionService::new(storage.clone(), clock.clone()));
    let emergency_stop = Arc::new(EmergencyStopService::new(storage).await.unwrap());
    let claims = TokenClaims {
        token_id: TokenId::new("tok-api-test").unwrap(),
        subject: Subject::Operator(OperatorId::new("opr-api-test").unwrap()),
        mission_id: MissionId::new("mis-api-test").unwrap(),
        parent_task_id: None,
        capabilities: vec![
            CapabilityId::new("MISSION_CONTROL").unwrap(),
            CapabilityId::new("EMERGENCY_STOP").unwrap(),
        ],
        scope_ref: "scope-api-test".to_string(),
        issued_at_unix: 900,
        expires_at_unix: 2_000,
        parent_token_id: None,
    };
    let token = SignedToken::issue(claims, "TOKEN-SIGNING-dev-01", keys.as_ref()).unwrap();
    (ApiState::new(auth, missions, emergency_stop, clock), token)
}

#[tokio::test]
async fn mission_mutations_use_verified_identity_and_honor_emergency_stop() {
    let (state, token) = test_state().await;
    let app = build_router(state);
    let token_json = serde_json::to_string(&token).unwrap();
    let auth = format!("Bearer {token_json}");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/missions")
                .header("authorization", &auth)
                .header("x-request-id", "req-create-test")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"id":"mis-api-test","name":"Lab mission","scope_ref":"scope-api-test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/emergency-stop")
                .header("authorization", &auth)
                .header("x-request-id", "req-stop-test")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"test stop"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/missions/mis-api-test/transition")
                .header("authorization", &auth)
                .header("x-request-id", "req-transition-test")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target_state":"ACTIVE"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mission_list_returns_kernel_owned_missions() {
    let (state, token) = test_state().await;
    let app = build_router(state);
    let token_json = serde_json::to_string(&token).unwrap();
    let auth = format!("Bearer {token_json}");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/missions")
                .header("authorization", &auth)
                .header("x-request-id", "req-list-create-test")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"id":"mis-api-test","name":"List mission","scope_ref":"scope-api-test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/missions")
                .header("authorization", auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["data"][0]["id"], "mis-api-test");
}

#[tokio::test]
async fn unsupported_resources_return_explicit_unavailable_state() {
    let (state, token) = test_state().await;
    let app = build_router(state);
    let token_json = serde_json::to_string(&token).unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/findings")
                .header("authorization", format!("Bearer {token_json}"))
                .header("x-request-id", "req-unavailable-test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "UNAVAILABLE");
}

#[tokio::test]
async fn mutation_requires_valid_request_id() {
    let (state, token) = test_state().await;
    let app = build_router(state);
    let token_json = serde_json::to_string(&token).unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/emergency-stop")
                .header("authorization", format!("Bearer {token_json}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"missing id"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn health_requires_verified_bearer_token() {
    let (state, token) = test_state().await;
    let app = build_router(state);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let token_json = serde_json::to_string(&token).unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header("authorization", format!("Bearer {token_json}"))
                .header("x-request-id", "req-api-test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["meta"]["request_id"], "req-api-test");
    assert_eq!(json["data"]["status"], "ready");
}
