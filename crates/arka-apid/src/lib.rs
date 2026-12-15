#![forbid(unsafe_code)]

use arka_core_types::clock::Clock;
use arka_core_types::errors::{ExternalSecurityError, KernelSecurityError};
use arka_core_types::id::{CapabilityId, MissionId, OperatorId};
use arka_core_types::mission::MissionState;
use arka_core_types::subject::{AuthenticatedContext, Subject};
use arka_crypto::json_strict::StrictJsonParser;
use arka_crypto::token::SignedToken;
use arka_kernel::{AuthenticationService, EmergencyStopService, MissionService};
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::timeout;

const API_VERSION: &str = "v1";
const MAX_BODY_SIZE: usize = 65_536;
const RATE_LIMIT_PER_MINUTE: u32 = 120;
const REPLAY_CACHE_CAPACITY: usize = 4_096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CAPABILITY_MISSION_CONTROL: &str = "MISSION_CONTROL";
const CAPABILITY_EMERGENCY_STOP: &str = "EMERGENCY_STOP";

#[derive(Clone)]
pub struct ApiState {
    auth: Arc<AuthenticationService>,
    missions: Arc<MissionService>,
    emergency_stop: Arc<EmergencyStopService>,
    clock: Arc<dyn Clock>,
    replay_cache: Arc<Mutex<ReplayCache>>,
    rate_limiter: Arc<Mutex<RateLimiter>>,
}

impl ApiState {
    pub fn new(
        auth: Arc<AuthenticationService>,
        missions: Arc<MissionService>,
        emergency_stop: Arc<EmergencyStopService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            auth,
            missions,
            emergency_stop,
            clock,
            replay_cache: Arc::new(Mutex::new(ReplayCache::default())),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::default())),
        }
    }
}

#[derive(Clone)]
struct RequestContext {
    request_id: String,
    auth: AuthenticatedContext,
}

#[derive(Default)]
struct ReplayCache {
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl ReplayCache {
    fn consume(&mut self, request_id: &str) -> bool {
        if !self.seen.insert(request_id.to_string()) {
            return false;
        }
        self.order.push_back(request_id.to_string());
        if self.order.len() > REPLAY_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }
}

#[derive(Default)]
struct RateLimiter {
    window_started: Option<std::time::Instant>,
    requests: u32,
}

impl RateLimiter {
    fn allow(&mut self) -> bool {
        let now = std::time::Instant::now();
        if self
            .window_started
            .map(|started| now.duration_since(started) >= Duration::from_secs(60))
            .unwrap_or(true)
        {
            self.window_started = Some(now);
            self.requests = 0;
        }
        if self.requests >= RATE_LIMIT_PER_MINUTE {
            return false;
        }
        self.requests += 1;
        true
    }
}

#[derive(Debug, Serialize)]
struct ApiMeta {
    api_version: &'static str,
    request_id: String,
    timestamp_unix: u64,
}

#[derive(Debug, Serialize)]
struct ApiSuccess<T> {
    data: T,
    meta: ApiMeta,
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    code: &'static str,
    message: &'static str,
    retryable: bool,
}

#[derive(Debug, Serialize)]
struct ApiErrorResponse {
    error: ApiErrorBody,
    meta: ApiMeta,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    authenticated_subject: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateMissionRequest {
    id: String,
    name: String,
    scope_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionMissionRequest {
    target_state: MissionState,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmergencyStopRequest {
    reason: String,
}

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/missions", get(list_missions).post(create_mission))
        .route("/api/v1/missions/:id", get(get_mission))
        .route("/api/v1/missions/:id/transition", post(transition_mission))
        .route(
            "/api/v1/emergency-stop/status",
            get(get_emergency_stop_status),
        )
        .route("/api/v1/emergency-stop", post(trigger_emergency_stop))
        .route("/api/v1/emergency-stop/clear", post(clear_emergency_stop))
        .route("/api/v1/proposals", get(unavailable))
        .route("/api/v1/approvals", get(unavailable).post(unavailable))
        .route("/api/v1/approvals/submit", post(unavailable))
        .route("/api/v1/approvals/reject", post(unavailable))
        .route("/api/v1/assets", get(unavailable))
        .route("/api/v1/agents", get(unavailable))
        .route("/api/v1/tasks", get(unavailable))
        .route("/api/v1/evidence", get(unavailable))
        .route("/api/v1/findings", get(unavailable))
        .route("/api/v1/findings/trace", get(unavailable))
        .route("/api/v1/reports", get(unavailable))
        .route("/api/v1/audit/records", get(unavailable))
        .route("/api/v1/audit/verify", post(unavailable))
        .route("/api/v1/settings", get(unavailable))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_SIZE))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .with_state(state)
}

async fn authenticate(
    State(state): State<ApiState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let request_id = request_id(request.headers());
    if !state
        .rate_limiter
        .lock()
        .map(|mut limiter| limiter.allow())
        .unwrap_or(false)
    {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "Request rate limit exceeded.",
            true,
            request_id,
            now_unix(),
        );
    }
    let unauthorized = || {
        error_response(
            StatusCode::UNAUTHORIZED,
            "AUTHENTICATION_REQUIRED",
            "A valid authenticated operator session is required.",
            false,
            request_id.clone(),
            now_unix(),
        )
    };

    let Some(value) = request.headers().get(header::AUTHORIZATION) else {
        return unauthorized();
    };
    let Ok(value) = value.to_str() else {
        return unauthorized();
    };
    let Some(raw_token) = value.strip_prefix("Bearer ") else {
        return unauthorized();
    };
    let Ok(parsed) = StrictJsonParser::parse(raw_token) else {
        return unauthorized();
    };
    let Ok(token) = serde_json::from_value::<SignedToken>(parsed) else {
        return unauthorized();
    };
    let Ok(auth) = state.auth.authenticate(&token) else {
        return unauthorized();
    };
    if !auth.subject.is_operator() {
        return unauthorized();
    }

    if request.method() != Method::GET
        && (supplied_request_id(request.headers()).is_none()
            || !state
                .replay_cache
                .lock()
                .map(|mut cache| cache.consume(&request_id))
                .unwrap_or(false))
    {
        return error_response(
            StatusCode::CONFLICT,
            "REPLAY_DETECTED",
            "A unique request correlation ID is required for each mutation.",
            false,
            request_id,
            now_unix(),
        );
    }

    request
        .extensions_mut()
        .insert(RequestContext { request_id, auth });
    match timeout(REQUEST_TIMEOUT, next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

async fn health(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
) -> Response {
    json_response(
        StatusCode::OK,
        ApiSuccess {
            data: HealthResponse {
                status: "ready",
                authenticated_subject: context.auth.subject.identifier().to_string(),
            },
            meta: meta(&context.request_id, state.clock.now_unix()),
        },
    )
}

async fn list_missions(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
) -> Response {
    match state.missions.list_missions(&context.auth).await {
        Ok(missions) => json_response(
            StatusCode::OK,
            ApiSuccess {
                data: missions,
                meta: meta(&context.request_id, state.clock.now_unix()),
            },
        ),
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn get_mission(
    Path(id): Path<String>,
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
) -> Response {
    let Ok(id) = MissionId::new(id) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            context.request_id,
            state.clock.now_unix(),
        );
    };
    match state.missions.get_mission(&id, &context.auth).await {
        Ok(mission) => json_response(
            StatusCode::OK,
            ApiSuccess {
                data: mission,
                meta: meta(&context.request_id, state.clock.now_unix()),
            },
        ),
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn create_mission(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
    body: Bytes,
) -> Response {
    if !has_capability(&context.auth, CAPABILITY_MISSION_CONTROL) {
        return capability_error(context, &state);
    }
    let request: CreateMissionRequest = match parse_body(body) {
        Ok(request) => request,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                context.request_id,
                state.clock.now_unix(),
            )
        }
    };
    let Ok(id) = MissionId::new(request.id) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            context.request_id,
            state.clock.now_unix(),
        );
    };
    match state
        .missions
        .create_mission(id, request.name, request.scope_ref, &context.auth)
        .await
    {
        Ok(mission) => json_response(
            StatusCode::CREATED,
            ApiSuccess {
                data: mission,
                meta: meta(&context.request_id, state.clock.now_unix()),
            },
        ),
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn transition_mission(
    Path(id): Path<String>,
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
    body: Bytes,
) -> Response {
    if !has_capability(&context.auth, CAPABILITY_MISSION_CONTROL) {
        return capability_error(context, &state);
    }
    let Ok(id) = MissionId::new(id) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            context.request_id,
            state.clock.now_unix(),
        );
    };
    let request: TransitionMissionRequest = match parse_body(body) {
        Ok(request) => request,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                context.request_id,
                state.clock.now_unix(),
            )
        }
    };
    match state
        .missions
        .transition_mission(&id, request.target_state, &context.auth)
        .await
    {
        Ok(mission) => json_response(
            StatusCode::OK,
            ApiSuccess {
                data: mission,
                meta: meta(&context.request_id, state.clock.now_unix()),
            },
        ),
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn get_emergency_stop_status(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
) -> Response {
    match state.emergency_stop.get_status().await {
        Ok(status) => json_response(
            StatusCode::OK,
            ApiSuccess {
                data: status,
                meta: meta(&context.request_id, state.clock.now_unix()),
            },
        ),
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn trigger_emergency_stop(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
    body: Bytes,
) -> Response {
    if !has_capability(&context.auth, CAPABILITY_EMERGENCY_STOP) {
        return capability_error(context, &state);
    }
    let request: EmergencyStopRequest = match parse_body::<EmergencyStopRequest>(body) {
        Ok(request) if !request.reason.trim().is_empty() => request,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                context.request_id,
                state.clock.now_unix(),
            )
        }
    };
    let Ok(operator) = operator_id(&context.auth) else {
        return api_error(
            StatusCode::FORBIDDEN,
            "AUTHORIZATION_DENIED",
            context.request_id,
            state.clock.now_unix(),
        );
    };
    match state
        .emergency_stop
        .trigger(&operator, &request.reason, state.clock.now_unix())
        .await
    {
        Ok(()) => get_emergency_stop_status(Extension(context), State(state)).await,
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn clear_emergency_stop(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
    body: Bytes,
) -> Response {
    if !has_capability(&context.auth, CAPABILITY_EMERGENCY_STOP) {
        return capability_error(context, &state);
    }
    let request: EmergencyStopRequest = match parse_body::<EmergencyStopRequest>(body) {
        Ok(request) if !request.reason.trim().is_empty() => request,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                context.request_id,
                state.clock.now_unix(),
            )
        }
    };
    let Ok(operator) = operator_id(&context.auth) else {
        return api_error(
            StatusCode::FORBIDDEN,
            "AUTHORIZATION_DENIED",
            context.request_id,
            state.clock.now_unix(),
        );
    };
    match state
        .emergency_stop
        .clear(&operator, &request.reason, state.clock.now_unix())
        .await
    {
        Ok(()) => get_emergency_stop_status(Extension(context), State(state)).await,
        Err(error) => kernel_error(error, context.request_id, state.clock.now_unix()),
    }
}

async fn unavailable(
    Extension(context): Extension<RequestContext>,
    State(state): State<ApiState>,
) -> Response {
    json_response(
        StatusCode::NOT_IMPLEMENTED,
        ApiErrorResponse {
            error: ApiErrorBody {
                code: "UNAVAILABLE",
                message: "No trusted kernel-backed read model is implemented for this resource.",
                retryable: false,
            },
            meta: meta(&context.request_id, state.clock.now_unix()),
        },
    )
}

fn operator_id(context: &AuthenticatedContext) -> Result<OperatorId, ()> {
    match &context.subject {
        Subject::Operator(operator) => Ok(operator.clone()),
        _ => Err(()),
    }
}

fn has_capability(context: &AuthenticatedContext, capability: &str) -> bool {
    CapabilityId::new(capability)
        .map(|id| context.has_capability(&id))
        .unwrap_or(false)
}

fn capability_error(context: RequestContext, state: &ApiState) -> Response {
    api_error(
        StatusCode::FORBIDDEN,
        "AUTHORIZATION_DENIED",
        context.request_id,
        state.clock.now_unix(),
    )
}

fn parse_body<T: DeserializeOwned>(body: Bytes) -> Result<T, ()> {
    if body.len() > MAX_BODY_SIZE {
        return Err(());
    }
    let raw = std::str::from_utf8(&body).map_err(|_| ())?;
    let value = StrictJsonParser::parse(raw).map_err(|_| ())?;
    serde_json::from_value(value).map_err(|_| ())
}

fn kernel_error(error: KernelSecurityError, request_id: String, timestamp_unix: u64) -> Response {
    let external = ExternalSecurityError::from(error);
    let status = if external.code == "INTERNAL_SECURITY_ERROR" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::FORBIDDEN
    };
    json_response(
        status,
        ApiErrorResponse {
            error: ApiErrorBody {
                code: "AUTHORIZATION_DENIED",
                message: "The security kernel denied the requested operation.",
                retryable: external.retryable,
            },
            meta: meta(&request_id, timestamp_unix),
        },
    )
}

fn api_error(
    status: StatusCode,
    code: &'static str,
    request_id: String,
    timestamp_unix: u64,
) -> Response {
    json_response(
        status,
        ApiErrorResponse {
            error: ApiErrorBody {
                code,
                message: if code == "AUTHENTICATION_REQUIRED" {
                    "A valid authenticated operator session is required."
                } else if code == "INVALID_REQUEST" {
                    "The request did not satisfy the required schema."
                } else {
                    "The security kernel denied the requested operation."
                },
                retryable: false,
            },
            meta: meta(&request_id, timestamp_unix),
        },
    )
}

fn json_response<T: Serialize>(status: StatusCode, body: T) -> Response {
    match serde_json::to_vec(&body) {
        Ok(body) => (status, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn error_response(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retryable: bool,
    request_id: String,
    timestamp_unix: u64,
) -> Response {
    json_response(
        status,
        ApiErrorResponse {
            error: ApiErrorBody {
                code,
                message,
                retryable,
            },
            meta: meta(&request_id, timestamp_unix),
        },
    )
}

fn meta(request_id: &str, timestamp_unix: u64) -> ApiMeta {
    ApiMeta {
        api_version: API_VERSION,
        request_id: request_id.to_string(),
        timestamp_unix,
    }
}

fn supplied_request_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(ToOwned::to_owned)
}

fn request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("req-{}", REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
