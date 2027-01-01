use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;

use super::{AuthHttpState, PeerIp, add_no_store_headers, emit_access_denied, request_context};
use crate::error::AuthError;
use crate::principal::RequestContext;
use crate::scim::axum_transport::{
    dispatch_create_group, dispatch_create_user, dispatch_delete_group, dispatch_delete_user, dispatch_get_group,
    dispatch_get_user, dispatch_list_groups, dispatch_list_users, dispatch_patch_group, dispatch_patch_user,
    dispatch_replace_group, dispatch_replace_user, dispatch_resource_types, dispatch_schemas,
    dispatch_service_provider_config, scim_error_response, scim_json_response,
};
use crate::scim::{SCIM_MAX_BODY_BYTES, SCIM_SCHEMA_ERROR, ScimError, ScimService};

fn scim_rate_limited_response(retry_after_secs: u64) -> Response {
    let body = serde_json::json!({
        "schemas": [SCIM_SCHEMA_ERROR],
        "status": "429",
        "scimType": "tooMany",
        "detail": "rate limit exceeded",
    });
    let mut resp = scim_json_response(StatusCode::TOO_MANY_REQUESTS, &body);
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, v);
    }
    resp
}

async fn prepare_scim<'a>(
    auth_state: &'a AuthHttpState,
    ctx: &RequestContext,
) -> Result<&'a Arc<ScimService>, Response> {
    let now = crate::crypto::now_unix_secs();
    if let Err(err) = auth_state.service.check_polling_rate_limit(ctx, now) {
        emit_access_denied(&auth_state.service, ctx, "scim_rate_limited").await;
        let retry_after = match err {
            AuthError::RateLimited { retry_after_secs } => retry_after_secs,
            _ => 60,
        };
        return Err(scim_rate_limited_response(retry_after));
    }
    if let Some(svc) = auth_state.scim.as_ref() {
        Ok(svc)
    } else {
        emit_access_denied(&auth_state.service, ctx, "scim_not_configured").await;
        Err(scim_error_response(&ScimError::Forbidden("SCIM 2.0 provisioning is not configured".to_owned())))
    }
}

async fn finalize_scim_response(auth_state: &AuthHttpState, ctx: &RequestContext, resp: Response) -> Response {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let reason = if status == StatusCode::UNAUTHORIZED { "scim_unauthorized" } else { "scim_forbidden" };
        emit_access_denied(&auth_state.service, ctx, reason).await;
        if let Err(AuthError::RateLimited { retry_after_secs }) =
            auth_state.service.check_ip_rate_limit(ctx, crate::crypto::now_unix_secs())
        {
            emit_access_denied(&auth_state.service, ctx, "scim_auth_rate_limited").await;
            return scim_rate_limited_response(retry_after_secs);
        }
    }
    resp
}

/// Builds a generic SCIM 2.0 Axum [`Router`] sharing [`AuthHttpState`] (requiring
/// [`AuthHttpState::with_scim`] to be configured; returns RFC 7644 `403 Forbidden` when unset).
///
/// Routes mounted relative to the router root:
/// - `GET  /ServiceProviderConfig`
/// - `GET  /ResourceTypes`
/// - `GET  /Schemas`
/// - `GET|POST /Users`
/// - `GET|PUT|PATCH|DELETE /Users/{id}`
/// - `GET|POST /Groups`
/// - `GET|PUT|PATCH|DELETE /Groups/{id}`
pub fn scim_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    Router::new()
        .route("/ServiceProviderConfig", get(handle_service_provider_config::<S>))
        .route("/ResourceTypes", get(handle_resource_types::<S>))
        .route("/Schemas", get(handle_schemas::<S>))
        .route("/Users", get(handle_list_users::<S>).post(handle_create_user::<S>))
        .route(
            "/Users/{id}",
            get(handle_get_user::<S>)
                .put(handle_replace_user::<S>)
                .patch(handle_patch_user::<S>)
                .delete(handle_delete_user::<S>),
        )
        .route("/Groups", get(handle_list_groups::<S>).post(handle_create_group::<S>))
        .route(
            "/Groups/{id}",
            get(handle_get_group::<S>)
                .put(handle_replace_group::<S>)
                .patch(handle_patch_group::<S>)
                .delete(handle_delete_group::<S>),
        )
        .layer(DefaultBodyLimit::max(SCIM_MAX_BODY_BYTES))
        .layer(axum::middleware::map_response(add_no_store_headers))
}

/// Mounts [`scim_routes`] onto an existing host application [`Router`] at `mount_prefix`
/// (e.g. `"/scim/v2"`), handling `""` / `"/"` cleanly via [`Router::merge`].
pub fn mount_scim_routes<S>(router: Router<S>, mount_prefix: &str) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    let prefix = crate::normalize_mount_prefix(mount_prefix);
    if prefix.is_empty() { router.merge(scim_routes::<S>()) } else { router.nest(&prefix, scim_routes::<S>()) }
}

async fn handle_service_provider_config<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_service_provider_config(svc, &headers).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_resource_types<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, headers: HeaderMap) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_resource_types(svc, &headers).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_schemas<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, headers: HeaderMap) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_schemas(svc, &headers).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_list_users<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, req: Request) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_list_users(svc, req).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_create_user<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, req: Request) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_create_user(svc, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_get_user<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_get_user(svc, &headers, &id).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_replace_user<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_replace_user(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_patch_user<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_patch_user(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_delete_user<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_delete_user(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_list_groups<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, req: Request) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_list_groups(svc, req).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_create_group<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, req: Request) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_create_group(svc, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_get_group<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_get_group(svc, &headers, &id).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_replace_group<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_replace_group(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_patch_group<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_patch_group(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}

async fn handle_delete_group<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(req.headers(), &auth_state.http_config, peer_ip);
    let svc = match prepare_scim(&auth_state, &ctx).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let resp = dispatch_delete_group(svc, &id, req, Some(ctx.clone())).await;
    finalize_scim_response(&auth_state, &ctx, resp).await
}
