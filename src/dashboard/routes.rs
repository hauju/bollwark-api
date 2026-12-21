//! Admin HTTP routes. Only mounted when `ADMIN_DB_PATH` is set in config.
//! All routes require a bearer token matching `ADMIN_TOKEN`.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;

use super::types::SiteSummary;
use super::{DecisionLog, Sessions};
use crate::config::AppConfig;
use crate::site::types::SitePolicy;
use crate::storage::Store;
use crate::storage::memory::InMemoryStore;

#[derive(Clone)]
pub struct AdminState {
    pub sessions: Sessions,
    pub log: DecisionLog,
    pub token: Arc<String>,
    pub store: Arc<InMemoryStore>,
    /// Needed to validate a submitted [`SitePolicy`] against the values it
    /// will actually be merged with at request time — a partial override is
    /// only checkable in combination with the process config.
    pub config: AppConfig,
}

pub fn router(state: AdminState) -> Router {
    Router::new()
        .route(
            "/v1/admin/sessions",
            get(list_sessions).delete(clear_sessions),
        )
        .route("/v1/admin/sessions/{id}", get(get_session))
        .route("/v1/admin/stats", get(get_stats))
        .route("/v1/admin/analytics", get(get_analytics))
        .route("/v1/admin/training", get(get_training))
        .route("/v1/admin/sites", get(list_sites))
        .route("/v1/admin/sites/{id}", axum::routing::delete(delete_site))
        .route(
            "/v1/admin/sites/{id}/data",
            axum::routing::delete(erase_site_data),
        )
        .route("/v1/admin/sites/{id}/activity", get(site_activity))
        .route("/v1/admin/sites/{id}/preview", get(preview))
        .route(
            "/v1/admin/sites/{id}/decisions",
            get(decisions).post(label_decision),
        )
        .route(
            "/v1/admin/sites/{id}/rotate",
            axum::routing::post(rotate_site),
        )
        .route(
            "/v1/admin/sites/{id}/name",
            axum::routing::put(update_site_name),
        )
        .route(
            "/v1/admin/sites/{id}/origins",
            axum::routing::put(update_site_origins),
        )
        .route(
            "/v1/admin/sites/{id}/policy",
            axum::routing::put(update_site_policy),
        )
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct ListParams {
    #[serde(default)]
    limit: Option<u32>,
}

async fn list_sessions(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    // Cap at a sane upper bound so a misconfigured client can't ask for the
    // whole table.
    let limit = params.limit.unwrap_or(100).min(1000);
    match state.sessions.list(limit).await {
        Ok(sessions) => Json(json!({ "sessions": sessions })).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin list_sessions failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

async fn clear_sessions(State(state): State<AdminState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    match state.log.clear().await {
        Ok(()) => {
            tracing::info!("admin: cleared all session rows");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin clear_sessions failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "clear failed").into_response()
        }
    }
}

async fn get_session(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    match state.sessions.get(id).await {
        Ok(Some(s)) => Json(s).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "not found").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin get_session failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct DecisionFilter {
    pub hours: Option<u32>,
    pub q: Option<String>,
    pub review: Option<bool>,
    pub before: Option<i64>,
    pub attempt: Option<i64>,
    pub preview: Option<u32>,
}

async fn preview(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(site): Path<uuid::Uuid>,
    Query(params): Query<AnalyticsParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let thresholds = match state.store.get_site_by_key(&site).await {
        Ok(Some(s)) => s.policy.resolve(&state.config).verify,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(error=%e, "preview policy unavailable");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match state
        .sessions
        .preview(site.to_string(), params.hours.unwrap_or(24))
        .await
    {
        Ok(buckets) => Json(json!({
            "block_min": thresholds.block_min,
            "shadow_min": thresholds.shadow_min,
            "buckets": buckets,
        }))
        .into_response(),
        Err(e) => {
            tracing::warn!(error=%e, "preview query failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn decisions(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(site): Path<uuid::Uuid>,
    Query(filter): Query<DecisionFilter>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    match state.sessions.decisions(site.to_string(), filter).await {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "decision query failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn label_decision(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(site): Path<uuid::Uuid>,
    Json(body): Json<crate::api::types::FeedbackRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    match state.log.label(body.challenge_id, site, body.verdict).await {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => StatusCode::NOT_FOUND,
        Err(e) => {
            tracing::warn!(error = %e, "decision label failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
    .into_response()
}

async fn get_stats(State(state): State<AdminState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    match state.sessions.stats().await {
        Ok(mut stats) => {
            // The DB can't know how many records were dropped before they were
            // written — merge in the writer's live drop counter.
            stats.dropped_records = state.log.dropped_count();
            Json(stats).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin get_stats failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct AnalyticsParams {
    #[serde(default)]
    hours: Option<u32>,
    #[serde(default)]
    site_key: Option<String>,
}

async fn get_analytics(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<AnalyticsParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    // Clamp the window to 30 days; below 1h the bucket math degenerates.
    let hours = params.hours.unwrap_or(24).clamp(1, 720);
    let site_key = params.site_key.filter(|s| !s.is_empty());
    match state.sessions.analytics(hours, site_key).await {
        Ok(analytics) => Json(analytics).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin get_analytics failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct TrainingParams {
    #[serde(default)]
    after_id: Option<i64>,
    #[serde(default)]
    limit: Option<u32>,
}

/// Pseudonymous training samples, keyset-paged: `after_id` is the last id the
/// caller holds, `limit` is clamped to 1..=1000, and the caller loops until
/// `next_after_id` is null. This is what bollwark-dx pulls into its
/// retention-bounded mirror; a self-hoster can export the same way.
async fn get_training(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<TrainingParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let after_id = params.after_id.unwrap_or(0).max(0);
    let limit = params.limit.unwrap_or(500).clamp(1, 1000);
    match state.sessions.training(after_id, limit).await {
        Ok(page) => Json(page).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin get_training failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

async fn list_sites(State(state): State<AdminState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }

    let sites = match state.store.list_sites() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "admin list_sites: store read failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "store read failed").into_response();
        }
    };

    // Per-site activity is best-effort: if the decision log query fails
    // (e.g. a transient SQLite hiccup), fall back to an empty map so the
    // operator still sees the registered sites with zeroed counters.
    let activity = state.sessions.site_activity().await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "admin list_sites: activity query failed");
        Default::default()
    });

    let summaries: Vec<SiteSummary> = sites
        .into_iter()
        .map(|s| {
            let key = s.site_key.to_string();
            let act = activity.get(&key).cloned().unwrap_or_default();
            SiteSummary {
                site_key: key,
                name: s.name,
                created_at: s.created_at.to_rfc3339(),
                allowed_origins: s.allowed_origins,
                policy: s.policy,
                puzzle_count: act.puzzle_count,
                verify_count: act.verify_count,
                last_seen: act.last_seen,
                avg_bot_probability: act.avg_bot_probability,
            }
        })
        .collect();

    Json(json!({ "sites": summaries })).into_response()
}

#[derive(Debug, Deserialize)]
struct ActivityParams {
    #[serde(default)]
    since: Option<String>,
}

/// First and last solved challenge of one site, at or after `since` (RFC 3339)
/// when given: `{ "first_verify_at", "last_verify_at" }`, both `null` until
/// there is one. What bollwark-dx's `verify_setup` asks to tell "installed and
/// working" from "not yet".
async fn site_activity(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<ActivityParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    // Normalised to the log's own `+00:00` form, so the lexicographic
    // comparison in the query stays chronological whatever offset was sent.
    let since = match params.since.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match chrono::DateTime::parse_from_rfc3339(raw) {
            Ok(t) => Some(t.with_timezone(&chrono::Utc).to_rfc3339()),
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid since").into_response(),
        },
    };
    match state.store.get_site_by_key(&site_key).await {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::NOT_FOUND, "site not found").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin site_activity: store read failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "store read failed").into_response();
        }
    }
    match state
        .sessions
        .site_verify_activity(site_key.to_string(), since)
        .await
    {
        Ok(activity) => Json(activity).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin site_activity failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response()
        }
    }
}

async fn rotate_site(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    let new_secret = hex::encode(rand::random::<[u8; 32]>());
    match state
        .store
        .rotate_site_secret(&site_key, new_secret.clone())
        .await
    {
        Ok(()) => {
            tracing::info!(site_key = %site_key, "admin: rotated site secret");
            Json(json!({ "site_key": site_key.to_string(), "secret_key": new_secret }))
                .into_response()
        }
        Err(crate::error::CaptchaError::NotFound) => {
            (StatusCode::NOT_FOUND, "site not found").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin rotate_site failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "rotate failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct UpdateOriginsRequest {
    #[serde(default)]
    allowed_origins: Vec<String>,
}

/// Replace a site's scoring policy. The body *is* the policy object, and it
/// replaces the stored one wholesale rather than merging — `{}` clears every
/// override and returns the site to the process defaults. Partial merge would
/// make "unset this override" unexpressible, since `null` and "absent" both
/// have to mean inherit for the type to work at all.
async fn update_site_policy(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(policy): Json<SitePolicy>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    // Same validation as POST /v1/sites: reject anything that would silently
    // disable this site's protection or make a tier band unreachable.
    if let Err(msg) = policy.validate(&state.config) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    match state.store.update_site_policy(&site_key, policy).await {
        Ok(()) => {
            tracing::info!(
                site_key = %site_key,
                cleared = policy.is_empty(),
                "admin: updated site policy"
            );
            Json(json!({ "site_key": site_key.to_string(), "policy": policy })).into_response()
        }
        Err(crate::error::CaptchaError::NotFound) => {
            (StatusCode::NOT_FOUND, "site not found").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin update_site_policy failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "update failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct UpdateNameRequest {
    name: String,
}

/// Rename a site. Trimmed and length-checked exactly like `POST /v1/sites`,
/// through the same function, so a name that could not have been created here
/// cannot be renamed into either.
///
/// The site's identity is its `site_key`; the name is only a label, so nothing
/// an integrator embedded changes and no scoring is affected. It is a separate
/// route from `/origins` and `/policy` for the same reason those are separate
/// from each other — each replaces exactly one thing, so a client that only
/// wants to rename need not read and echo back the rest.
async fn update_site_name(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateNameRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    let name = match crate::site::types::normalize_site_name(&body.name) {
        Ok(n) => n,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    match state.store.update_site_name(&site_key, name.clone()).await {
        Ok(()) => {
            tracing::info!(site_key = %site_key, "admin: renamed site");
            Json(json!({ "site_key": site_key.to_string(), "name": name })).into_response()
        }
        Err(crate::error::CaptchaError::NotFound) => {
            (StatusCode::NOT_FOUND, "site not found").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin update_site_name failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "update failed").into_response()
        }
    }
}

/// Replace a site's origin allowlist without rotating its secret. Validates +
/// normalizes each entry exactly like `POST /v1/sites`; a bad entry → 400.
async fn update_site_origins(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateOriginsRequest>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    let origins = match crate::site::types::normalize_origins(&body.allowed_origins) {
        Ok(o) => o,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    match state
        .store
        .update_site_origins(&site_key, origins.clone())
        .await
    {
        Ok(()) => {
            tracing::info!(site_key = %site_key, "admin: updated site origins");
            Json(json!({ "site_key": site_key.to_string(), "allowed_origins": origins }))
                .into_response()
        }
        Err(crate::error::CaptchaError::NotFound) => {
            (StatusCode::NOT_FOUND, "site not found").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin update_site_origins failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "update failed").into_response()
        }
    }
}

#[derive(Deserialize)]
struct EraseParams {
    challenge_id: Option<uuid::Uuid>,
}

async fn erase_site_data(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
    Query(params): Query<EraseParams>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    match state.log.erase(id, params.challenge_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin erase data failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "erase failed").into_response()
        }
    }
}

async fn delete_site(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    let site_key = match uuid::Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid site_key").into_response(),
    };
    match state.store.delete_site(&site_key).await {
        Ok(()) => {
            tracing::info!(site_key = %site_key, "admin: deleted site");
            Json(json!({ "ok": true })).into_response()
        }
        Err(crate::error::CaptchaError::NotFound) => {
            (StatusCode::NOT_FOUND, "site not found").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin delete_site failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "delete failed").into_response()
        }
    }
}

#[allow(clippy::result_large_err)]
fn check_auth(state: &AdminState, headers: &HeaderMap) -> Result<(), axum::response::Response> {
    let token = crate::api::extract::bearer_token(headers);
    let Some(token) = token else {
        return Err((StatusCode::UNAUTHORIZED, "missing bearer token").into_response());
    };
    let a = token.as_bytes();
    let b = state.token.as_bytes();
    if a.len() != b.len() {
        return Err((StatusCode::UNAUTHORIZED, "invalid token").into_response());
    }
    // Constant-time XOR-OR; token entropy is high enough that a timing attack
    // is impractical, but we avoid `==` on the off-chance the runtime
    // short-circuits on first mismatch.
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "invalid token").into_response())
    }
}
