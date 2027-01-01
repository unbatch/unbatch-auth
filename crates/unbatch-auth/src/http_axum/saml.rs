use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Query, Request, State};
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use cookie::{Cookie, SameSite};
use serde::{Deserialize, Serialize};

use super::{
    AuthHttpConfig, AuthHttpError, AuthHttpState, PeerIp, auth_cookie_path, bad_request_response,
    build_session_cookie_header, emit_access_denied, extract_cookie_value, is_safe_relative_redirect,
    payload_too_large_response, request_context, revoke_existing_cookie_session, revoke_uncommitted_session,
    validate_cookie_parts,
};
use crate::AuthService;
use crate::error::{AuthError, PublicErrorCode};
pub use crate::providers::saml::saml_state_cookie_hash;
use crate::providers::saml::{SamlBinding, SamlStartResult};

/// Maximum `application/x-www-form-urlencoded` body size accepted by the SAML 2.0 ACS POST endpoint (1 MiB).
const SAML_ACS_BODY_LIMIT_BYTES: usize = 1024 * 1024;
/// Maximum `RelayState` byte length accepted in SAML ACS form submissions.
const MAX_SAML_RELAY_STATE_BYTES: usize = 256;

/// Builds the `HttpOnly` SAML browser state-binding `Set-Cookie` header.
///
/// When `SessionConfig::cookie_secure == true`, sets `SameSite=None; Secure` so browsers deliver
/// the state cookie on cross-site `IdP` `POST` callbacks to `/saml/{provider}/acs`; when
/// `cookie_secure == false` (localhost HTTP dev/tests), uses `SameSite=Lax`.
///
/// # Errors
/// Returns [`AuthError::Config`] if cookie attributes or the formatted header value are invalid.
pub fn build_saml_state_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
    state_hash: &str,
    max_age_secs: i64,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    let path = auth_cookie_path(&http_cfg.mount_prefix);
    validate_cookie_parts(&http_cfg.saml_state_cookie_name, &path, None)?;
    let same_site = if cfg.cookie_secure { SameSite::None } else { SameSite::Lax };
    let cookie = Cookie::build((http_cfg.saml_state_cookie_name.clone(), state_hash.to_owned()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(same_site)
        .path(path)
        .max_age(cookie::time::Duration::seconds(max_age_secs.max(0)))
        .build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| AuthError::config_with_source("invalid SAML cookie header", e))
}

/// Builds a `Set-Cookie` header that clears the SAML state-binding cookie (`Max-Age=0`).
///
/// # Errors
/// Returns [`AuthError::Config`] if cookie attributes or the formatted header value are invalid.
pub fn build_clear_saml_state_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    let path = auth_cookie_path(&http_cfg.mount_prefix);
    validate_cookie_parts(&http_cfg.saml_state_cookie_name, &path, None)?;
    let same_site = if cfg.cookie_secure { SameSite::None } else { SameSite::Lax };
    let cookie = Cookie::build((http_cfg.saml_state_cookie_name.clone(), String::new()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(same_site)
        .path(path)
        .max_age(cookie::time::Duration::seconds(0))
        .build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| AuthError::config_with_source("invalid SAML cookie header", e))
}

fn with_clear_saml_state_cookie(mut resp: Response, service: &AuthService, http_cfg: &AuthHttpConfig) -> Response {
    if let Ok(clear) = build_clear_saml_state_cookie_header(service, http_cfg) {
        resp.headers_mut().append(SET_COOKIE, clear);
    }
    resp
}

fn saml_error_response(http_cfg: &AuthHttpConfig, err: AuthError) -> Response {
    if let Some(ref path) = http_cfg.saml_error_redirect_path
        && is_safe_relative_redirect(path)
    {
        let problem = err.to_problem_details();
        let code_str = problem.code.map_or("auth_error", PublicErrorCode::as_str);
        let (base, frag) = match path.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (path.as_str(), None),
        };
        let sep = if base.contains('?') { '&' } else { '?' };
        let location = match frag {
            Some(f) => format!("{base}{sep}error={code_str}#{f}"),
            None => format!("{base}{sep}error={code_str}"),
        };
        if let Ok(val) = HeaderValue::from_str(&location) {
            let mut resp = StatusCode::SEE_OTHER.into_response();
            resp.headers_mut().insert(LOCATION, val);
            return resp;
        }
    }
    AuthHttpError(err).into_response()
}

fn build_saml_mfa_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
    challenge_token: &str,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    validate_cookie_parts(&http_cfg.oidc_mfa_cookie_name, &cfg.cookie_path, cfg.cookie_domain.as_deref())?;
    let mut builder = Cookie::build((http_cfg.oidc_mfa_cookie_name.clone(), challenge_token.to_owned()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(SameSite::Lax)
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(300));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| AuthError::config_with_source("invalid MFA cookie header", e))
}

async fn audit_saml_failure_logged(
    service: &AuthService,
    provider: &str,
    reason: &str,
    ctx: &crate::principal::RequestContext,
) {
    if let Err(err) = service.audit_saml_failure(provider, reason, ctx).await {
        tracing::warn!(provider, reason, error = %err, "failed to record SAML failure audit event");
    }
}

pub(super) fn saml_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    Router::new()
        .route("/saml/{provider}/metadata", get(handle_saml_metadata::<S>))
        .route("/saml/{provider}/login", get(handle_saml_login::<S>))
        .route(
            "/saml/{provider}/acs",
            post(handle_saml_acs::<S>).layer(DefaultBodyLimit::max(SAML_ACS_BODY_LIMIT_BYTES)),
        )
}

async fn handle_saml_metadata<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(provider): Path<String>,
    headers: HeaderMap,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = auth_state.service.check_polling_rate_limit(&ctx, crate::crypto::now_unix_secs()) {
        return AuthHttpError(err).into_response();
    }
    match auth_state.service.saml_sp_metadata_xml(&provider).await {
        Ok(xml) => {
            let mut resp = (StatusCode::OK, xml).into_response();
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"));
            resp
        }
        Err(AuthError::Forbidden(_)) => {
            emit_access_denied(&auth_state.service, &ctx, "unknown_saml_provider").await;
            AuthHttpError(AuthError::Forbidden("unknown SAML provider".into())).into_response()
        }
        Err(err) => AuthHttpError(err).into_response(),
    }
}

#[derive(Deserialize)]
struct SamlLoginQuery {
    #[serde(default)]
    redirect_to: Option<String>,
}

#[derive(Serialize)]
struct SamlPostBindingResponse {
    binding: &'static str,
    action_url: String,
    saml_request: String,
    relay_state: String,
    request_id: String,
    expires_at: i64,
}

async fn handle_saml_login<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(provider): Path<String>,
    headers: HeaderMap,
    query_res: Result<Query<SamlLoginQuery>, axum::extract::rejection::QueryRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = auth_state.service.check_ip_rate_limit(&ctx, crate::crypto::now_unix_secs()) {
        return AuthHttpError(err).into_response();
    }
    let request_ttl_secs = match auth_state.service.saml_provider_request_ttl_secs(&provider).await {
        Ok(Some(ttl)) => ttl,
        Ok(None) => {
            emit_access_denied(&auth_state.service, &ctx, "unknown_saml_provider").await;
            return AuthHttpError(AuthError::Forbidden("unknown SAML provider".into())).into_response();
        }
        Err(err) => return AuthHttpError(err).into_response(),
    };
    let Ok(Query(query)) = query_res else {
        return bad_request_response("Malformed SAML login query parameters");
    };

    // Fail closed on open-redirect attempts in `redirect_to`.
    let safe_redirect = match query.redirect_to {
        Some(raw) => {
            if !is_safe_relative_redirect(&raw) {
                emit_access_denied(&auth_state.service, &ctx, "saml_unsafe_redirect_to").await;
                return bad_request_response("Invalid redirect_to parameter: must be a safe relative path");
            }
            Some(raw)
        }
        None => None,
    };

    let start: SamlStartResult = match auth_state.service.start_saml_login(&provider, safe_redirect).await {
        Ok(s) => s,
        Err(err) => return AuthHttpError(err).into_response(),
    };

    let state_hash = saml_state_cookie_hash(&provider, start.relay_state.expose());
    let state_cookie = match build_saml_state_cookie_header(
        &auth_state.service,
        &auth_state.http_config,
        &state_hash,
        request_ttl_secs,
    ) {
        Ok(c) => c,
        Err(err) => return AuthHttpError(err).into_response(),
    };

    let mut resp = match start.binding {
        SamlBinding::HttpRedirect => {
            let loc_val = match HeaderValue::from_str(&start.redirect_url) {
                Ok(v) => v,
                Err(err) => {
                    return AuthHttpError(AuthError::config_with_source("invalid SAML IdP redirect URL", err))
                        .into_response();
                }
            };
            let mut r = StatusCode::TEMPORARY_REDIRECT.into_response();
            r.headers_mut().insert(LOCATION, loc_val);
            r
        }
        SamlBinding::HttpPost => axum::Json(SamlPostBindingResponse {
            binding: "http_post",
            action_url: start.post_action_url,
            saml_request: start.post_saml_request_b64,
            relay_state: start.relay_state.expose().to_owned(),
            request_id: start.request_id,
            expires_at: start.expires_at,
        })
        .into_response(),
    };
    resp.headers_mut().append(SET_COOKIE, state_cookie);
    resp
}

struct ParsedSamlAcsForm {
    saml_response: String,
    relay_state: Option<String>,
}

fn parse_saml_acs_form(bytes: &[u8]) -> Result<ParsedSamlAcsForm, &'static str> {
    let mut saml_response: Option<String> = None;
    let mut saw_relay_state = false;
    let mut relay_state: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(bytes) {
        match k.as_ref() {
            "SAMLResponse" => {
                if saml_response.is_some() {
                    return Err("duplicate SAMLResponse parameter");
                }
                if v.trim().is_empty() {
                    return Err("empty SAMLResponse parameter");
                }
                saml_response = Some(v.into_owned());
            }
            "RelayState" => {
                if saw_relay_state {
                    return Err("duplicate RelayState parameter");
                }
                saw_relay_state = true;
                if v.len() > MAX_SAML_RELAY_STATE_BYTES || v.chars().any(char::is_control) {
                    return Err("invalid or oversized RelayState parameter");
                }
                if !v.trim().is_empty() {
                    relay_state = Some(v.into_owned());
                }
            }
            _ => {}
        }
    }
    let Some(saml_response) = saml_response else {
        return Err("missing SAMLResponse parameter");
    };
    Ok(ParsedSamlAcsForm { saml_response, relay_state })
}

#[expect(
    clippy::too_many_lines,
    reason = "SAML ACS POST handler covering body bounds, form parsing, state cookie, verification, MFA, and session cookies"
)]
async fn handle_saml_acs<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(provider): Path<String>,
    req: Request,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let now = crate::crypto::now_unix_secs();

    if let Err(err) = auth_state.service.check_ip_rate_limit(&ctx, now) {
        return AuthHttpError(err).into_response();
    }

    match auth_state.service.saml_provider_request_ttl_secs(&provider).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            emit_access_denied(&auth_state.service, &ctx, "unknown_saml_provider").await;
            return AuthHttpError(AuthError::Forbidden("unknown SAML provider".into())).into_response();
        }
        Err(err) => return AuthHttpError(err).into_response(),
    }

    let ct_ok = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    if !ct_ok {
        audit_saml_failure_logged(&auth_state.service, &provider, "saml_acs_invalid_content_type", &ctx).await;
        return bad_request_response("SAML ACS requires Content-Type: application/x-www-form-urlencoded");
    }

    let Ok(bytes): Result<Bytes, _> = axum::body::to_bytes(body, SAML_ACS_BODY_LIMIT_BYTES).await else {
        audit_saml_failure_logged(&auth_state.service, &provider, "saml_acs_payload_too_large", &ctx).await;
        return payload_too_large_response();
    };

    let form = match parse_saml_acs_form(&bytes) {
        Ok(f) => f,
        Err(reason) => {
            audit_saml_failure_logged(&auth_state.service, &provider, "saml_acs_malformed_form", &ctx).await;
            return bad_request_response(reason);
        }
    };

    // Login CSRF defense: verify browser-bound HttpOnly state cookie BEFORE touching ChallengeStore.
    // Do NOT clear the state cookie on mismatch so cross-site probes cannot abort a legitimate login.
    let mut clear_state_cookie = !auth_state.http_config.saml_require_state_cookie;
    if auth_state.http_config.saml_require_state_cookie {
        let state_cookie_ok = form.relay_state.as_deref().is_some_and(|rs| {
            let expected = saml_state_cookie_hash(&provider, rs);
            extract_cookie_value(&headers, &auth_state.http_config.saml_state_cookie_name)
                .is_some_and(|ck| crate::crypto::ct_eq(ck.as_bytes(), expected.as_bytes()))
        });
        if !state_cookie_ok {
            audit_saml_failure_logged(&auth_state.service, &provider, "saml_state_cookie_mismatch", &ctx).await;
            return saml_error_response(&auth_state.http_config, AuthError::InvalidChallenge);
        }
        clear_state_cookie = true;
    }

    let maybe_clear = |resp: Response| {
        if clear_state_cookie {
            with_clear_saml_state_cookie(resp, &auth_state.service, &auth_state.http_config)
        } else {
            resp
        }
    };

    let (issued, redirect_to) = match auth_state
        .service
        .complete_saml_acs_inner(&provider, &form.saml_response, form.relay_state.as_deref(), &ctx, now)
        .await
    {
        Ok(res) => res,
        Err(AuthError::MfaRequired { challenge_token }) => {
            if let Some(ref mfa_path) = auth_state.http_config.saml_mfa_redirect_path
                && is_safe_relative_redirect(mfa_path)
                && let Ok(loc_val) = HeaderValue::from_str(mfa_path)
                && let Ok(mfa_cookie) =
                    build_saml_mfa_cookie_header(&auth_state.service, &auth_state.http_config, challenge_token.expose())
            {
                let mut resp = StatusCode::SEE_OTHER.into_response();
                resp.headers_mut().insert(LOCATION, loc_val);
                resp.headers_mut().append(SET_COOKIE, mfa_cookie);
                return maybe_clear(resp);
            }
            return maybe_clear(AuthHttpError(AuthError::MfaRequired { challenge_token }).into_response());
        }
        Err(err) => {
            return maybe_clear(saml_error_response(&auth_state.http_config, err));
        }
    };

    let target = redirect_to
        .filter(|r| is_safe_relative_redirect(r))
        .unwrap_or_else(|| auth_state.http_config.default_post_login_redirect.clone());
    if !is_safe_relative_redirect(&target) {
        revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
        return maybe_clear(
            AuthHttpError(AuthError::config("unsafe post-login redirect URI configured")).into_response(),
        );
    }
    let location_val = match HeaderValue::from_str(&target) {
        Ok(v) => v,
        Err(e) => {
            revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
            return maybe_clear(
                AuthHttpError(AuthError::config_with_source("invalid post-login redirect URI", e)).into_response(),
            );
        }
    };
    let cookie_val = match build_session_cookie_header(&auth_state.service, issued.token.expose()) {
        Ok(v) => v,
        Err(err) => {
            revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
            return maybe_clear(AuthHttpError(err).into_response());
        }
    };
    if let Err(err) = revoke_existing_cookie_session(&auth_state.service, &headers, &ctx).await {
        revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
        return maybe_clear(AuthHttpError(err).into_response());
    }

    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(LOCATION, location_val);
    resp.headers_mut().append(SET_COOKIE, cookie_val);
    maybe_clear(resp)
}
