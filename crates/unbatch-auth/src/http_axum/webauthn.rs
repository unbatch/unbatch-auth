use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::Deserialize;

use super::{
    AuthHttpError, AuthHttpState, MAX_TOKEN_FIELD_BYTES, MAX_USERNAME_BYTES, PeerIp, STANDARD_BODY_LIMIT_BYTES,
    authenticate_interactive_principal, bad_request_response, finalize_session_json_response, json_rejection_response,
    not_found_response, payload_too_large_response, request_context, verify_csrf_and_audit,
};
use crate::providers::webauthn::{
    AuthenticationCredentialResponse, MAX_CREDENTIAL_ID_B64_LEN, RegistrationCredentialResponse,
    WebAuthnAuthenticationStartResponse, WebAuthnCredentialSummary, WebAuthnRegistrationStartResponse,
};

/// Maximum JSON request body size accepted by WebAuthn finish endpoints (128 KiB).
const WEBAUTHN_BODY_LIMIT_BYTES: usize = 128 * 1024;
const MAX_WEBAUTHN_LABEL_BYTES: usize = 128;

pub(super) fn webauthn_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    Router::new()
        .route(
            "/webauthn/register/begin",
            post(handle_webauthn_register_begin::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        )
        .route(
            "/webauthn/register/finish",
            post(handle_webauthn_register_finish::<S>).layer(DefaultBodyLimit::max(WEBAUTHN_BODY_LIMIT_BYTES)),
        )
        .route(
            "/webauthn/authenticate/begin",
            post(handle_webauthn_auth_begin::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        )
        .route(
            "/webauthn/authenticate/finish",
            post(handle_webauthn_auth_finish::<S>).layer(DefaultBodyLimit::max(WEBAUTHN_BODY_LIMIT_BYTES)),
        )
        .route("/webauthn/credentials", get(handle_webauthn_list_credentials::<S>))
        .route("/webauthn/credentials/{id}", delete(handle_webauthn_delete_credential::<S>))
}

async fn handle_webauthn_register_begin<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<WebAuthnRegistrationStartResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await?;
    let principal = authenticate_interactive_principal(&auth_state, &headers, &ctx).await?;
    let resp = auth_state.service.begin_webauthn_registration(&principal, &ctx).await?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnRegisterFinishRequest {
    challenge_id: String,
    credential: RegistrationCredentialResponse,
    #[serde(default)]
    label: Option<String>,
}

async fn handle_webauthn_register_finish<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<WebAuthnRegisterFinishRequest>, JsonRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await {
        return err.into_response();
    }
    let principal = match authenticate_interactive_principal(&auth_state, &headers, &ctx).await {
        Ok(p) => p,
        Err(err) => return err.into_response(),
    };
    let Json(body) = match body_res {
        Ok(b) => b,
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON WebAuthn registration payload"),
    };
    if body.challenge_id.trim().is_empty()
        || body.challenge_id.len() > MAX_TOKEN_FIELD_BYTES
        || body.label.as_ref().is_some_and(|l| l.len() > MAX_WEBAUTHN_LABEL_BYTES)
    {
        return bad_request_response("WebAuthn registration field is missing or exceeds maximum allowed length");
    }
    match auth_state
        .service
        .finish_webauthn_registration(&principal, &body.challenge_id, &body.credential, body.label, &ctx)
        .await
    {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(err) => AuthHttpError(err).into_response(),
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnAuthBeginRequest {
    #[serde(default)]
    username: Option<String>,
}

async fn handle_webauthn_auth_begin<S>(State(state): State<S>, PeerIp(peer_ip): PeerIp, req: Request) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await {
        return err.into_response();
    }
    let bytes: Bytes = match axum::body::to_bytes(body, STANDARD_BODY_LIMIT_BYTES).await {
        Ok(b) => b,
        Err(_) => return payload_too_large_response(),
    };
    let parsed: WebAuthnAuthBeginRequest = if bytes.is_empty() {
        WebAuthnAuthBeginRequest::default()
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => return bad_request_response("Malformed JSON WebAuthn authentication begin payload"),
        }
    };
    if parsed.username.as_ref().is_some_and(|u| u.len() > MAX_USERNAME_BYTES) {
        return bad_request_response("username exceeds maximum allowed length");
    }
    match auth_state.service.begin_webauthn_authentication(parsed.username.as_deref(), &ctx).await {
        Ok(resp) => Json::<WebAuthnAuthenticationStartResponse>(resp).into_response(),
        Err(err) => AuthHttpError(err).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnAuthFinishRequest {
    challenge_id: String,
    credential: AuthenticationCredentialResponse,
}

async fn handle_webauthn_auth_finish<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<WebAuthnAuthFinishRequest>, JsonRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await {
        return err.into_response();
    }
    let Json(body) = match body_res {
        Ok(b) => b,
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON WebAuthn authentication finish payload"),
    };
    if body.challenge_id.trim().is_empty() || body.challenge_id.len() > MAX_TOKEN_FIELD_BYTES {
        return bad_request_response("challenge_id is missing or exceeds maximum allowed length");
    }
    let issued =
        match auth_state.service.finish_webauthn_authentication(&body.challenge_id, &body.credential, &ctx).await {
            Ok(s) => s,
            Err(err) => return AuthHttpError(err).into_response(),
        };
    match finalize_session_json_response(&auth_state.service, &headers, &ctx, issued).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn handle_webauthn_list_credentials<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<Vec<WebAuthnCredentialSummary>>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let principal = authenticate_interactive_principal(&auth_state, &headers, &ctx).await?;
    let creds = auth_state.service.list_webauthn_credentials(&principal).await?;
    Ok(Json(creds))
}

async fn handle_webauthn_delete_credential<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await {
        return err.into_response();
    }
    let principal = match authenticate_interactive_principal(&auth_state, &headers, &ctx).await {
        Ok(p) => p,
        Err(err) => return err.into_response(),
    };
    if id.is_empty() || id.len() > MAX_CREDENTIAL_ID_B64_LEN {
        return not_found_response("WebAuthn credential not found");
    }
    match auth_state.service.delete_webauthn_credential(&principal, &id, &ctx).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => not_found_response("WebAuthn credential not found"),
        Err(err) => AuthHttpError(err).into_response(),
    }
}
