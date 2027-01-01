#[cfg(feature = "saml")]
mod saml;
#[cfg(feature = "scim")]
mod scim;
#[cfg(feature = "webauthn")]
mod webauthn;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::DefaultBodyLimit;
#[cfg(any(feature = "oidc", feature = "kz", feature = "api-tokens"))]
use axum::extract::Path;
#[cfg(feature = "oidc")]
use axum::extract::Query;
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "kz",
    feature = "api-tokens",
    feature = "webauthn"
))]
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, FromRef, FromRequestParts, Request, State};
#[cfg(feature = "oidc")]
use axum::http::header::LOCATION;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, PRAGMA, REFERER, RETRY_AFTER, SET_COOKIE,
    USER_AGENT,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
#[cfg(feature = "oidc")]
use axum::response::Redirect;
use axum::response::{IntoResponse, Response};
#[cfg(feature = "api-tokens")]
use axum::routing::delete;
use axum::routing::{get, post};
use axum::{Json, Router};
use cookie::{Cookie, SameSite};
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "oidc",
    feature = "kz",
    feature = "api-tokens"
))]
use serde::Deserialize;
use serde::Serialize;
#[cfg(any(feature = "local", feature = "ldap", feature = "totp", feature = "kz"))]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "saml")]
pub use self::saml::{build_clear_saml_state_cookie_header, build_saml_state_cookie_header, saml_state_cookie_hash};
#[cfg(feature = "scim")]
pub use self::scim::{mount_scim_routes, scim_routes};
#[cfg(feature = "api-tokens")]
use crate::api_tokens::ApiTokenSummary;
use crate::audit::{AuditEvent, AuditEventType, AuditOutcome};
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "oidc",
    feature = "kz",
    feature = "api-tokens",
    feature = "saml",
    feature = "webauthn"
))]
use crate::error::PublicErrorCode;
use crate::error::{AuthError, ProblemDetails};
#[cfg(any(feature = "local", feature = "ldap", feature = "totp", feature = "kz", feature = "webauthn"))]
use crate::principal::IssuedSession;
#[cfg(any(feature = "local", feature = "ldap", feature = "totp"))]
use crate::principal::SecretString;
use crate::principal::{Principal, RequestContext};
#[cfg(feature = "oidc")]
pub use crate::providers::oidc::oidc_state_cookie_hash;
use crate::{ActiveProvidersInfo, AuthService, CookieSameSite};

static MISSING_PEER_IP_WARNED: AtomicBool = AtomicBool::new(false);

/// Maximum JSON request body size for standard auth endpoints (16 KiB).
const STANDARD_BODY_LIMIT_BYTES: usize = 16 * 1024;
/// Maximum JSON request body size for KZ EDS CMS/XML signature verification endpoints (3 MiB).
#[cfg(feature = "kz")]
const KZ_SIGNATURE_BODY_LIMIT_BYTES: usize = 3 * 1024 * 1024;
#[cfg(any(feature = "local", feature = "ldap", feature = "webauthn"))]
const MAX_USERNAME_BYTES: usize = 256;
#[cfg(any(feature = "local", feature = "ldap", feature = "totp"))]
const MAX_PASSWORD_BYTES: usize = 4096;
#[cfg(feature = "totp")]
const MAX_MFA_CODE_BYTES: usize = 64;
#[cfg(any(feature = "totp", feature = "kz", feature = "webauthn"))]
const MAX_TOKEN_FIELD_BYTES: usize = 512;
const MAX_USER_AGENT_CHARS: usize = 512;

/// Strategy for extracting the caller's IP address for rate limiting and SIEM audit (`src=`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ClientIpSource {
    /// Use the direct peer socket address from Axum's `ConnectInfo<SocketAddr>` extension (safe default).
    #[default]
    PeerAddr,
    /// Walk `X-Forwarded-For` from the RIGHT, skipping `hops` trusted reverse proxies
    /// (e.g., `TrustedProxyHops(1)` behind a single nginx/Envoy proxy), validating `IpAddr::from_str`,
    /// with fallback to `ConnectInfo<SocketAddr>`.
    TrustedProxyHops(usize),
    /// Trust a single proxy-overwritten header (e.g., `"cf-connecting-ip"` or `"x-real-ip"`),
    /// validating `IpAddr::from_str`, with fallback to `ConnectInfo<SocketAddr>`.
    SingleHeader(String),
}

/// HTTP-layer security configuration (CSRF allowlist, mount prefix, client IP extraction).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthHttpConfig {
    /// Allowed browser origins for CSRF checks on cookie-authenticated state-changing requests
    /// (e.g., `https://app.example.com`, `http://localhost:5173`).
    ///
    /// Empty by default; [`verify_csrf`] fails closed when empty unless
    /// [`Self::allow_any_origin_insecure`] is explicitly enabled.
    pub allowed_origins: BTreeSet<String>,
    /// Explicitly opt out of `Origin`/`Referer` allowlist enforcement when `allowed_origins` is empty
    /// (default `false`; intended ONLY for local development or non-browser test harnesses).
    pub allow_any_origin_insecure: bool,
    /// Route prefix where the auth router is mounted (default `"/auth"`; `""` or `"/"` mounts at root).
    pub mount_prefix: String,
    /// Require `X-Requested-With` header (or matching double-submit CSRF cookie) on browser
    /// state-changing endpoints (default `true`).
    pub require_csrf_header: bool,
    /// Optional double-submit CSRF cookie name (default `"unbatch_csrf"`).
    pub csrf_cookie_name: String,
    /// Cookie name used to bind the browser to an in-flight OIDC `state` parameter (default `"unbatch_oidc_state"`).
    pub oidc_state_cookie_name: String,
    /// Optional safe relative redirect path when an OIDC login requires local TOTP MFA
    /// (e.g., `"/mfa"`). When configured, the callback sets a short-lived `HttpOnly` cookie
    /// (`oidc_mfa_cookie_name`) and redirects with `303 See Other` instead of returning JSON `202`.
    pub oidc_mfa_redirect_path: Option<String>,
    /// Cookie name used to carry the pending MFA challenge token across an OIDC browser redirect
    /// (default `"unbatch_mfa_challenge"`).
    pub oidc_mfa_cookie_name: String,
    /// Optional safe relative redirect path when an OIDC callback fails (e.g., `"/login"`).
    /// When configured, the callback redirects with `303 See Other` and `?error=<code>`.
    pub oidc_error_redirect_path: Option<String>,
    /// Cookie name used to bind the browser to an in-flight SAML `RelayState` token (default `"unbatch_saml_state"`).
    pub saml_state_cookie_name: String,
    /// Require the `HttpOnly` browser-bound SAML state cookie on `POST /saml/{provider}/acs`
    /// to prevent SAML Login CSRF (default `true`; fail-closed).
    pub saml_require_state_cookie: bool,
    /// Optional safe relative redirect path when a SAML ACS login requires local TOTP MFA (e.g., `"/mfa"`).
    pub saml_mfa_redirect_path: Option<String>,
    /// Optional safe relative redirect path when a SAML ACS callback fails (e.g., `"/login"`).
    pub saml_error_redirect_path: Option<String>,
    /// Client IP extraction strategy for IP rate limiting and SIEM `src=` logging.
    pub client_ip_source: ClientIpSource,
    /// Default redirect URL after OIDC/SAML callback when no `redirect_to` was requested.
    pub default_post_login_redirect: String,
}

impl Default for AuthHttpConfig {
    fn default() -> Self {
        Self {
            allowed_origins: BTreeSet::new(),
            allow_any_origin_insecure: false,
            mount_prefix: "/auth".to_owned(),
            require_csrf_header: true,
            csrf_cookie_name: "unbatch_csrf".to_owned(),
            oidc_state_cookie_name: "unbatch_oidc_state".to_owned(),
            oidc_mfa_redirect_path: None,
            oidc_mfa_cookie_name: "unbatch_mfa_challenge".to_owned(),
            oidc_error_redirect_path: None,
            saml_state_cookie_name: "unbatch_saml_state".to_owned(),
            saml_require_state_cookie: true,
            saml_mfa_redirect_path: None,
            saml_error_redirect_path: None,
            client_ip_source: ClientIpSource::PeerAddr,
            default_post_login_redirect: "/".to_owned(),
        }
    }
}

impl AuthHttpConfig {
    /// Creates a new [`AuthHttpConfig`] with secure defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_allowed_origins(mut self, origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_allow_any_origin_insecure(mut self, allow: bool) -> Self {
        self.allow_any_origin_insecure = allow;
        self
    }

    #[must_use]
    pub fn with_mount_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mount_prefix = prefix.into();
        self
    }

    #[must_use]
    pub fn with_require_csrf_header(mut self, require: bool) -> Self {
        self.require_csrf_header = require;
        self
    }

    #[must_use]
    pub fn with_csrf_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.csrf_cookie_name = name.into();
        self
    }

    #[must_use]
    pub fn with_oidc_state_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.oidc_state_cookie_name = name.into();
        self
    }

    #[must_use]
    pub fn with_oidc_mfa_redirect_path(mut self, path: Option<String>) -> Self {
        self.oidc_mfa_redirect_path = path;
        self
    }

    #[must_use]
    pub fn with_oidc_mfa_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.oidc_mfa_cookie_name = name.into();
        self
    }

    #[must_use]
    pub fn with_oidc_error_redirect_path(mut self, path: Option<String>) -> Self {
        self.oidc_error_redirect_path = path;
        self
    }

    #[must_use]
    pub fn with_saml_state_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.saml_state_cookie_name = name.into();
        self
    }

    #[must_use]
    pub fn with_saml_require_state_cookie(mut self, require: bool) -> Self {
        self.saml_require_state_cookie = require;
        self
    }

    #[must_use]
    pub fn with_saml_mfa_redirect_path(mut self, path: Option<String>) -> Self {
        self.saml_mfa_redirect_path = path;
        self
    }

    #[must_use]
    pub fn with_saml_error_redirect_path(mut self, path: Option<String>) -> Self {
        self.saml_error_redirect_path = path;
        self
    }

    #[must_use]
    pub fn with_client_ip_source(mut self, source: ClientIpSource) -> Self {
        self.client_ip_source = source;
        self
    }

    #[must_use]
    pub fn with_default_post_login_redirect(mut self, redirect: impl Into<String>) -> Self {
        self.default_post_login_redirect = redirect.into();
        self
    }
}

/// Shared Axum state holding the [`AuthService`], [`AuthHttpConfig`], and optional [`crate::scim::ScimService`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct AuthHttpState {
    pub service: Arc<AuthService>,
    pub http_config: AuthHttpConfig,
    #[cfg(feature = "scim")]
    pub scim: Option<Arc<crate::scim::ScimService>>,
}

impl AuthHttpState {
    pub fn new(service: Arc<AuthService>, http_config: AuthHttpConfig) -> Self {
        Self {
            service,
            http_config,
            #[cfg(feature = "scim")]
            scim: None,
        }
    }

    /// Attaches a [`crate::scim::ScimService`] to serve `/scim/v2/*` routes via [`auth_routes`]
    /// or [`mount_scim_routes`].
    #[cfg(feature = "scim")]
    #[must_use]
    pub fn with_scim(mut self, scim: Arc<crate::scim::ScimService>) -> Self {
        self.scim = Some(scim);
        self
    }
}

/// Wrapper implementing Axum's [`IntoResponse`] for [`AuthError`] or RFC 7807 `ProblemDetails`.
#[derive(Debug)]
pub struct AuthHttpError(pub AuthError);

impl From<AuthError> for AuthHttpError {
    fn from(err: AuthError) -> Self {
        Self(err)
    }
}

fn problem_response(problem: &ProblemDetails) -> Response {
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::to_string(problem).unwrap_or_else(|_| {
        r#"{"type":"urn:unbatch:auth:internal-error","title":"Internal error","status":500,"detail":"error"}"#
            .to_owned()
    });
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    if let Some(retry) = problem.retry_after_secs
        && let Ok(val) = HeaderValue::from_str(&retry.to_string())
    {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

impl IntoResponse for AuthHttpError {
    fn into_response(self) -> Response {
        problem_response(&self.0.to_problem_details())
    }
}

/// Internal RFC 7807 `400 Bad Request` helper for malformed JSON/query/oversized fields.
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "oidc",
    feature = "kz",
    feature = "api-tokens",
    feature = "saml",
    feature = "webauthn"
))]
fn bad_request_response(detail: impl Into<String>) -> Response {
    problem_response(&ProblemDetails {
        problem_type: "urn:unbatch:auth:bad-request".into(),
        title: "Bad request".into(),
        status: 400,
        detail: detail.into(),
        retry_after_secs: None,
        challenge_token: None,
        code: Some(PublicErrorCode::BadRequest),
    })
}

/// Internal RFC 7807 `413 Payload Too Large` helper for bounded request bodies.
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "kz",
    feature = "api-tokens",
    feature = "saml",
    feature = "webauthn"
))]
fn payload_too_large_response() -> Response {
    problem_response(&ProblemDetails {
        problem_type: "urn:unbatch:auth:payload-too-large".into(),
        title: "Payload too large".into(),
        status: 413,
        detail: "Request body exceeds maximum allowed size".into(),
        retry_after_secs: None,
        challenge_token: None,
        code: Some(PublicErrorCode::PayloadTooLarge),
    })
}

/// Internal RFC 7807 `404 Not Found` helper with uniform non-enumerating semantics.
#[cfg(any(feature = "api-tokens", feature = "webauthn"))]
fn not_found_response(detail: impl Into<String>) -> Response {
    problem_response(&ProblemDetails {
        problem_type: "urn:unbatch:auth:not-found".into(),
        title: "Not found".into(),
        status: 404,
        detail: detail.into(),
        retry_after_secs: None,
        challenge_token: None,
        code: None,
    })
}

/// Maps Axum `JsonRejection` to RFC 7807 `ProblemDetails`, preserving `413 Payload Too Large`
/// when `DefaultBodyLimit` rejects an oversized body.
#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "kz",
    feature = "api-tokens",
    feature = "webauthn"
))]
fn json_rejection_response(rej: &JsonRejection, malformed_detail: &str) -> Response {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        payload_too_large_response()
    } else {
        bad_request_response(malformed_detail)
    }
}

/// Non-failing extractor for peer socket IP from Axum's optional `ConnectInfo<SocketAddr>`.
#[derive(Debug, Clone, Copy)]
struct PeerIp(Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        let ip = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
        std::future::ready(Ok(PeerIp(ip)))
    }
}

async fn authenticate_request_token(service: &AuthService, token: &str) -> Result<Principal, AuthError> {
    #[cfg(feature = "api-tokens")]
    {
        service.authenticate_session_or_api_token(token).await
    }
    #[cfg(not(feature = "api-tokens"))]
    {
        service.authenticate_session_token(token).await
    }
}

async fn authenticate_interactive_principal(
    auth_state: &AuthHttpState,
    headers: &HeaderMap,
    ctx: &RequestContext,
) -> Result<Principal, AuthHttpError> {
    let Some(token) = extract_session_token(headers, &auth_state.service.config().session.cookie_name) else {
        emit_access_denied(&auth_state.service, ctx, "missing_session_token").await;
        return Err(AuthHttpError(AuthError::Unauthorized));
    };
    let principal = match authenticate_request_token(&auth_state.service, &token).await {
        Ok(p) => p,
        Err(err) => {
            if matches!(err, AuthError::Unauthorized) {
                emit_access_denied(&auth_state.service, ctx, "invalid_or_expired_session").await;
            }
            return Err(AuthHttpError(err));
        }
    };
    if principal.is_api_token() {
        emit_access_denied(&auth_state.service, ctx, "api_token_not_allowed_on_interactive_endpoint").await;
        return Err(AuthHttpError(AuthError::Forbidden(
            "this endpoint requires an interactive session and cannot be called with an API token".into(),
        )));
    }
    Ok(principal)
}

/// Axum extractor that authenticates the caller via session cookie or `Authorization: Bearer <token>`
/// (supporting both opaque session tokens and scoped API tokens when `feature = "api-tokens"` is enabled)
/// and yields the canonical [`Principal`], returning `401 Unauthorized` on failure.
#[derive(Debug, Clone)]
pub struct AuthPrincipal(pub Principal);

impl<S> FromRequestParts<S> for AuthPrincipal
where
    AuthHttpState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthHttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = AuthHttpState::from_ref(state);
        let peer_ip = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
        let ctx = request_context(&parts.headers, &auth_state.http_config, peer_ip);
        let Some(token) = extract_session_token(&parts.headers, &auth_state.service.config().session.cookie_name)
        else {
            emit_access_denied(&auth_state.service, &ctx, "missing_session_token").await;
            return Err(AuthHttpError(AuthError::Unauthorized));
        };
        match authenticate_request_token(&auth_state.service, &token).await {
            Ok(principal) => Ok(AuthPrincipal(principal)),
            Err(err) => {
                if matches!(err, AuthError::Unauthorized) {
                    emit_access_denied(&auth_state.service, &ctx, "invalid_or_expired_session").await;
                }
                Err(AuthHttpError(err))
            }
        }
    }
}

/// Optional Axum extractor that returns `Some(Principal)` if a valid session or API token is present,
/// `None` if no token or an expired/invalid token was provided, and propagates backend errors
/// (such as `500 Internal Server Error` on storage outages) instead of silently degrading to unauthenticated.
#[derive(Debug, Clone)]
pub struct OptionalAuthPrincipal(pub Option<Principal>);

impl<S> FromRequestParts<S> for OptionalAuthPrincipal
where
    AuthHttpState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthHttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = AuthHttpState::from_ref(state);
        let Some(token) = extract_session_token(&parts.headers, &auth_state.service.config().session.cookie_name)
        else {
            return Ok(OptionalAuthPrincipal(None));
        };
        match authenticate_request_token(&auth_state.service, &token).await {
            Ok(p) => Ok(OptionalAuthPrincipal(Some(p))),
            Err(AuthError::Unauthorized) => Ok(OptionalAuthPrincipal(None)),
            Err(err) => Err(AuthHttpError(err)),
        }
    }
}

pub(super) async fn add_no_store_headers(mut response: Response) -> Response {
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Builds the standard `/auth/*` Axum router (mounted at `/auth` or nested by the host app).
///
/// Routes mounted relative to the router root (nest at `/auth` or use [`auth_router`]):
/// - `GET  /providers`
/// - `POST /login` (requires `local` or `ldap`)
/// - `POST /password` (requires `local`)
/// - `POST /mfa/verify`, `POST /mfa/setup`, `POST /mfa/confirm`, `POST /mfa/disable` (requires `totp`)
/// - `GET  /tokens`, `POST /tokens`, `DELETE /tokens/{id}` (requires `api-tokens`)
/// - `POST /logout`
/// - `POST /logout-all`
/// - `GET  /me`
/// - `GET  /oidc/{provider}/start` & `GET /oidc/{provider}/callback` (requires `oidc`)
/// - `GET  /saml/{provider}/metadata`, `GET /saml/{provider}/login`, `POST /saml/{provider}/acs` (requires `saml`)
/// - `POST /webauthn/register/{begin,finish}`, `POST /webauthn/authenticate/{begin,finish}`,
///   `GET /webauthn/credentials`, `DELETE /webauthn/credentials/{id}` (requires `webauthn`)
/// - `/scim/v2/{ServiceProviderConfig,ResourceTypes,Schemas,Users,Groups}` (requires `scim` + [`AuthHttpState::with_scim`])
/// - `POST /kz/ncalayer/challenge` & `POST /kz/ncalayer/verify` (requires `kz`)
/// - `POST /kz/egov-qr/init`, `GET /kz/egov-qr/{id}/meta`, `GET|PUT /kz/egov-qr/{id}/data`,
///   `GET /kz/egov-qr/{id}/status`, `POST /kz/egov-qr/{id}/exchange` (requires `kz`)
pub fn auth_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    let router = Router::new()
        .route("/providers", get(handle_providers::<S>))
        .route("/me", get(handle_me::<S>))
        .route("/logout", post(handle_logout::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)))
        .route("/logout-all", post(handle_logout_all::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)));

    #[cfg(any(feature = "local", feature = "ldap"))]
    let router =
        router.route("/login", post(handle_login::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)));

    #[cfg(feature = "local")]
    let router = router
        .route("/password", post(handle_change_password::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)));

    #[cfg(feature = "totp")]
    let router = router
        .route("/mfa/verify", post(handle_mfa_verify::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)))
        .route("/mfa/setup", post(handle_mfa_setup::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)))
        .route("/mfa/confirm", post(handle_mfa_confirm::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)))
        .route("/mfa/disable", post(handle_mfa_disable::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)));

    #[cfg(feature = "api-tokens")]
    let router = router
        .route(
            "/tokens",
            get(handle_list_api_tokens::<S>)
                .post(handle_create_api_token::<S>)
                .layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        )
        .route("/tokens/{id}", delete(handle_revoke_api_token::<S>));

    #[cfg(feature = "oidc")]
    let router = router
        .route("/oidc/{provider}/start", get(handle_oidc_start::<S>))
        .route("/oidc/{provider}/callback", get(handle_oidc_callback::<S>));

    #[cfg(feature = "saml")]
    let router = router.merge(saml::saml_routes::<S>());

    #[cfg(feature = "webauthn")]
    let router = router.merge(webauthn::webauthn_routes::<S>());

    #[cfg(feature = "scim")]
    let router = router.nest("/scim/v2", scim::scim_routes::<S>());

    #[cfg(feature = "kz")]
    let router = router
        .route(
            "/kz/ncalayer/challenge",
            post(handle_kz_ncalayer_challenge::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        )
        .route(
            "/kz/ncalayer/verify",
            post(handle_kz_ncalayer_verify::<S>).layer(DefaultBodyLimit::max(KZ_SIGNATURE_BODY_LIMIT_BYTES)),
        )
        .route(
            "/kz/egov-qr/init",
            post(handle_kz_egov_qr_init::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        )
        .route("/kz/egov-qr/{id}/meta", get(handle_kz_egov_qr_meta::<S>))
        .route(
            "/kz/egov-qr/{id}/data",
            get(handle_kz_egov_qr_get_data::<S>)
                .put(handle_kz_egov_qr_put_data::<S>)
                .layer(DefaultBodyLimit::max(KZ_SIGNATURE_BODY_LIMIT_BYTES)),
        )
        .route("/kz/egov-qr/{id}/status", get(handle_kz_egov_qr_status::<S>))
        .route(
            "/kz/egov-qr/{id}/exchange",
            post(handle_kz_egov_qr_exchange::<S>).layer(DefaultBodyLimit::max(STANDARD_BODY_LIMIT_BYTES)),
        );

    router.layer(middleware::map_response(add_no_store_headers))
}

/// Mounts [`auth_routes`] onto an existing host application [`Router`] at `mount_prefix`,
/// handling `""` / `"/"` safely via [`Router::merge`] and non-empty prefixes via [`Router::nest`].
pub fn mount_auth_routes<S>(router: Router<S>, mount_prefix: &str) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    AuthHttpState: FromRef<S>,
{
    let prefix = crate::normalize_mount_prefix(mount_prefix);
    if prefix.is_empty() { router.merge(auth_routes::<S>()) } else { router.nest(&prefix, auth_routes::<S>()) }
}

/// Builds a ready-to-serve `Router` with routes mounted under `state.http_config.mount_prefix`
/// (default `"/auth"`; `""` or `"/"` mounts directly at the router root without panicking).
pub fn auth_router(state: AuthHttpState) -> Router {
    let prefix = state.http_config.mount_prefix.clone();
    mount_auth_routes(Router::new(), &prefix).with_state(state)
}

/// Reusable Axum middleware that enforces [`verify_csrf`] on state-changing HTTP methods
/// (`POST`, `PUT`, `PATCH`, `DELETE`) for host application routes sharing [`AuthHttpState`].
///
/// Safe methods (`GET`, `HEAD`, `OPTIONS`) pass through untouched. Requests carrying
/// `Authorization: Bearer <token>` bypass browser CSRF checks.
///
/// # Errors
/// Returns [`AuthHttpError`] wrapping [`AuthError::Forbidden`] if CSRF origin or header checks fail.
pub async fn csrf_middleware<S>(State(state): State<S>, request: Request, next: Next) -> Result<Response, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    if !matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let auth_state = AuthHttpState::from_ref(&state);
        let peer_ip = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
        let ctx = request_context(request.headers(), &auth_state.http_config, peer_ip);
        verify_csrf_and_audit(&auth_state, request.headers(), &ctx, true).await?;
    }
    Ok(next.run(request).await)
}

fn validate_cookie_parts(name: &str, path: &str, domain: Option<&str>) -> Result<(), AuthError> {
    let invalid_token = |s: &str| {
        s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b';' | b',' | b'=' | b'"' | b'\\'))
    };
    let invalid_attr = |s: &str| s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';');
    if invalid_token(name) {
        return Err(AuthError::config("invalid cookie name"));
    }
    if invalid_attr(path) {
        return Err(AuthError::config("invalid cookie path"));
    }
    if let Some(d) = domain
        && invalid_attr(d)
    {
        return Err(AuthError::config("invalid cookie domain"));
    }
    Ok(())
}

/// Builds a JS-readable double-submit CSRF cookie header (`HttpOnly = false`) matching
/// [`AuthHttpConfig::csrf_cookie_name`] and the session cookie's security attributes.
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
pub fn build_csrf_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
    csrf_token: &str,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    validate_cookie_parts(&http_cfg.csrf_cookie_name, &cfg.cookie_path, cfg.cookie_domain.as_deref())?;
    let max_age = cfg.absolute_timeout_secs.max(0);
    let mut builder = Cookie::build((http_cfg.csrf_cookie_name.clone(), csrf_token.to_owned()))
        .http_only(false)
        .secure(cfg.cookie_secure)
        .same_site(cookie_same_site(cfg.cookie_same_site))
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(max_age));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| AuthError::config_with_source("invalid CSRF cookie header", e))
}

/// Builds a `Set-Cookie` header that clears the double-submit CSRF cookie (`Max-Age=0`).
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
pub fn build_clear_csrf_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    validate_cookie_parts(&http_cfg.csrf_cookie_name, &cfg.cookie_path, cfg.cookie_domain.as_deref())?;
    let mut builder = Cookie::build((http_cfg.csrf_cookie_name.clone(), String::new()))
        .http_only(false)
        .secure(cfg.cookie_secure)
        .same_site(cookie_same_site(cfg.cookie_same_site))
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(0));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string())
        .map_err(|e| AuthError::config_with_source("invalid CSRF cookie header", e))
}

/// Extracts a non-empty `Authorization: Bearer <token>` header value (case-insensitive scheme per RFC 7235).
#[must_use]
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())?;
    let (scheme, rest) = val.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = rest.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
}

/// Extracts session token from `Authorization: Bearer <token>` or `Cookie: <cookie_name>=...`.
#[must_use]
pub fn extract_session_token(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    if let Some(bearer) = extract_bearer_token(headers) {
        return Some(bearer);
    }
    extract_cookie_value(headers, cookie_name)
}

#[must_use]
pub fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for raw in headers.get_all(COOKIE) {
        let Ok(s) = raw.to_str() else { continue };
        for part in s.split(';') {
            if let Ok(c) = Cookie::parse(part.trim())
                && c.name() == cookie_name
                && !c.value().is_empty()
            {
                return Some(c.value().to_owned());
            }
        }
    }
    None
}

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Validates CSRF defenses on state-changing requests.
///
/// Requests carrying `Authorization: Bearer ...` bypass browser CSRF checks when invoked on
/// Bearer-capable endpoints (`/logout`, `/logout-all`, or host API routes via [`csrf_middleware`]).
/// Browser requests MUST pass:
/// 1. At most one valid UTF-8 `Origin` header (duplicate or non-UTF-8 `Origin` always fails closed).
/// 2. `Origin` (or `Referer` origin) matches `http_config.allowed_origins` (case-insensitive, trailing `/` stripped).
///    If `allowed_origins` is empty, this check FAILS CLOSED unless `allow_any_origin_insecure` is `true`.
/// 3. If `require_csrf_header` is true, either `X-Requested-With` header is present OR `X-CSRF-Token` matches the
///    double-submit CSRF cookie in constant time.
///
/// # Errors
/// Returns [`AuthError::Forbidden`] if origin or CSRF token checks fail.
pub fn verify_csrf(headers: &HeaderMap, cfg: &AuthHttpConfig) -> Result<(), AuthError> {
    verify_csrf_inner(headers, cfg, true)
}

fn verify_csrf_inner(headers: &HeaderMap, cfg: &AuthHttpConfig, allow_bearer_bypass: bool) -> Result<(), AuthError> {
    if allow_bearer_bypass && extract_bearer_token(headers).is_some() {
        return Ok(());
    }

    // Reject duplicate or non-UTF-8 Origin headers unconditionally (fail closed).
    let origin_headers: Vec<&HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_headers.len() > 1 {
        return Err(AuthError::Forbidden("CSRF origin check failed: duplicate Origin headers".into()));
    }
    let parsed_origin = if let Some(raw_origin) = origin_headers.first() {
        let s = raw_origin
            .to_str()
            .map_err(|_| AuthError::Forbidden("CSRF origin check failed: invalid Origin encoding".into()))?;
        Some(normalize_origin(s))
    } else {
        None
    };

    if cfg.allowed_origins.is_empty() {
        if !cfg.allow_any_origin_insecure {
            return Err(AuthError::Forbidden(
                "CSRF origin check failed: allowed_origins is empty (configure allowed_origins or opt into allow_any_origin_insecure)".into(),
            ));
        }
    } else {
        let req_origin = if let Some(origin) = parsed_origin {
            Some(origin)
        } else {
            let referer_headers: Vec<&HeaderValue> = headers.get_all(REFERER).iter().collect();
            if referer_headers.len() > 1 {
                return Err(AuthError::Forbidden("CSRF origin check failed: duplicate Referer headers".into()));
            }
            referer_headers
                .first()
                .and_then(|v| v.to_str().ok())
                .and_then(extract_origin_from_url)
                .map(|o| normalize_origin(&o))
        };

        let allowed = req_origin
            .as_deref()
            .is_some_and(|origin| cfg.allowed_origins.iter().any(|a| normalize_origin(a) == origin));
        if !allowed {
            return Err(AuthError::Forbidden("CSRF origin check failed".into()));
        }
    }

    if cfg.require_csrf_header {
        let has_xrw =
            headers.get("x-requested-with").and_then(|v| v.to_str().ok()).is_some_and(|s| !s.trim().is_empty());

        let has_double_submit = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .zip(extract_cookie_value(headers, &cfg.csrf_cookie_name))
            .is_some_and(|(hdr, ck)| !hdr.is_empty() && crate::crypto::ct_eq(hdr.as_bytes(), ck.as_bytes()));

        if !has_xrw && !has_double_submit {
            return Err(AuthError::Forbidden("CSRF header missing (provide X-Requested-With or X-CSRF-Token)".into()));
        }
    }

    Ok(())
}

async fn emit_access_denied(service: &AuthService, ctx: &RequestContext, reason: &str) {
    let ev = AuditEvent::new(AuditEventType::AuthAccessDenied, AuditOutcome::Failure)
        .with_ip(ctx.ip_addr.clone())
        .with_reason(reason);
    if let Err(err) = service.emit_audit_event(ev).await {
        tracing::warn!(reason, error = %err, "failed to emit AUTH_ACCESS_DENIED audit event");
    }
}

async fn verify_csrf_and_audit(
    auth_state: &AuthHttpState,
    headers: &HeaderMap,
    ctx: &RequestContext,
    allow_bearer_bypass: bool,
) -> Result<(), AuthHttpError> {
    if let Err(err) = verify_csrf_inner(headers, &auth_state.http_config, allow_bearer_bypass) {
        emit_access_denied(&auth_state.service, ctx, "csrf_check_failed").await;
        return Err(AuthHttpError(err));
    }
    Ok(())
}

/// Verifies same-origin `Origin` (or fallback `Referer`) headers on state-changing requests
/// against either an explicit `expected_origin` (e.g. `"https://app.example.com"`) or the
/// request's `Host` header when `expected_origin` is `None`.
///
/// Fail-closed rules:
/// - Rejects duplicate or non-UTF-8 `Origin` headers, duplicate `Referer` headers, and `Origin: null`.
/// - Accepts only `http://` or `https://` origins without embedded userinfo (`@`) or whitespace.
/// - Allows requests that omit both `Origin` and `Referer` (callers should pair this with
///   CSRF token or `X-Requested-With` verification).
/// - When `expected_origin` is `None`, requires a non-empty `Host` header matching the origin authority.
///
/// # Errors
/// Returns [`AuthError::Config`] if `expected_origin` is malformed, or [`AuthError::Forbidden`]
/// if the request origin check fails.
pub fn verify_same_origin(headers: &HeaderMap, expected_origin: Option<&str>) -> Result<(), AuthError> {
    let origin_headers: Vec<&HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_headers.len() > 1 {
        return Err(AuthError::Forbidden("duplicate Origin headers rejected".into()));
    }
    let candidate = if let Some(v) = origin_headers.first() {
        let s = v.to_str().map_err(|_| AuthError::Forbidden("invalid Origin header encoding".into()))?.trim();
        if s.is_empty() { None } else { Some(s) }
    } else {
        let referer_headers: Vec<&HeaderValue> = headers.get_all(REFERER).iter().collect();
        if referer_headers.len() > 1 {
            return Err(AuthError::Forbidden("duplicate Referer headers rejected".into()));
        }
        referer_headers.first().and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
    };

    let Some(raw) = candidate else {
        return Ok(());
    };
    if raw.eq_ignore_ascii_case("null") {
        return Err(AuthError::Forbidden("cross-origin request with null Origin rejected".into()));
    }
    let Some((origin_scheme, origin_authority)) = extract_http_origin_parts(raw) else {
        return Err(AuthError::Forbidden("invalid Origin/Referer header".into()));
    };

    if let Some(configured) = expected_origin.map(str::trim).filter(|s| !s.is_empty()) {
        let Some((expected_scheme, expected_authority)) = extract_http_origin_parts(configured) else {
            return Err(AuthError::config("invalid expected_origin configuration"));
        };
        if origin_scheme.eq_ignore_ascii_case(expected_scheme)
            && origin_authority.eq_ignore_ascii_case(expected_authority)
        {
            return Ok(());
        }
        return Err(AuthError::Forbidden(format!(
            "Origin '{origin_scheme}://{origin_authority}' does not match configured public origin"
        )));
    }

    let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(AuthError::Forbidden("missing Host header for Origin validation".into()));
    };
    if origin_authority.eq_ignore_ascii_case(host) {
        Ok(())
    } else {
        Err(AuthError::Forbidden(format!("cross-origin request from '{origin_authority}' rejected for host '{host}'")))
    }
}

fn extract_http_origin_parts(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some((scheme, authority))
}

fn extract_origin_from_url(raw: &str) -> Option<String> {
    let scheme_end = raw.find("://")?;
    let scheme = &raw[..scheme_end];
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    let after_scheme = &raw[scheme_end + 3..];
    let host_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..host_end];
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

fn cookie_same_site(mode: CookieSameSite) -> SameSite {
    match mode {
        CookieSameSite::Lax => SameSite::Lax,
        CookieSameSite::Strict => SameSite::Strict,
    }
}

/// Builds the `HttpOnly` session cookie `Set-Cookie` header matching [`crate::SessionConfig`].
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
pub fn build_session_cookie_header(service: &AuthService, token: &str) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    validate_cookie_parts(&cfg.cookie_name, &cfg.cookie_path, cfg.cookie_domain.as_deref())?;
    let max_age = cfg.absolute_timeout_secs.max(0);
    let mut builder = Cookie::build((cfg.cookie_name.clone(), token.to_owned()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(cookie_same_site(cfg.cookie_same_site))
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(max_age));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

/// Builds a `Set-Cookie` header that clears the session cookie (`Max-Age=0`).
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
pub fn build_clear_session_cookie_header(service: &AuthService) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    validate_cookie_parts(&cfg.cookie_name, &cfg.cookie_path, cfg.cookie_domain.as_deref())?;
    let mut builder = Cookie::build((cfg.cookie_name.clone(), String::new()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(cookie_same_site(cfg.cookie_same_site))
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(0));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

fn extract_client_ip(headers: &HeaderMap, source: &ClientIpSource, peer_ip: Option<IpAddr>) -> Option<String> {
    let from_header: Option<IpAddr> = match source {
        ClientIpSource::PeerAddr => {
            if peer_ip.is_none() && !MISSING_PEER_IP_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "ClientIpSource::PeerAddr observed no ConnectInfo<SocketAddr>; serve the router with `into_make_service_with_connect_info::<SocketAddr>()` or configure TrustedProxyHops/SingleHeader so per-IP rate limiting is active"
                );
            }
            None
        }
        ClientIpSource::TrustedProxyHops(hops) => {
            if *hops == 0 {
                None
            } else {
                headers
                    .get_all("x-forwarded-for")
                    .iter()
                    .rev()
                    .filter_map(|raw| raw.to_str().ok())
                    .flat_map(|s| s.rsplit(','))
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .nth(*hops - 1)
                    .and_then(|ip| ip.parse::<IpAddr>().ok())
            }
        }
        ClientIpSource::SingleHeader(name) => {
            let mut vals = headers.get_all(name.as_str()).iter();
            match (vals.next(), vals.next()) {
                (Some(v), None) => v.to_str().ok().and_then(|s| s.trim().parse::<IpAddr>().ok()),
                _ => None,
            }
        }
    };
    from_header.or(peer_ip).map(|ip| ip.to_string())
}

fn request_context(headers: &HeaderMap, cfg: &AuthHttpConfig, peer_ip: Option<IpAddr>) -> RequestContext {
    let ip_addr = extract_client_ip(headers, &cfg.client_ip_source, peer_ip);
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().filter(|c| !c.is_control()).take(MAX_USER_AGENT_CHARS).collect::<String>());
    RequestContext { ip_addr, user_agent }
}

#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "oidc",
    feature = "kz",
    feature = "saml",
    feature = "webauthn"
))]
async fn revoke_uncommitted_session(service: &AuthService, session_id: &str) {
    if let Err(err) = service.sessions().revoke_session(session_id, crate::crypto::now_unix_secs()).await {
        tracing::warn!(session_id, error = %err, "failed to roll back newly issued session");
    }
}

#[cfg(any(feature = "local", feature = "ldap", feature = "totp", feature = "kz", feature = "webauthn"))]
async fn finalize_session_json_response(
    service: &AuthService,
    headers: &HeaderMap,
    ctx: &RequestContext,
    issued: IssuedSession,
) -> Result<Response, AuthHttpError> {
    let cookie_val = match build_session_cookie_header(service, issued.token.expose()) {
        Ok(v) => v,
        Err(err) => {
            revoke_uncommitted_session(service, &issued.session.session_id).await;
            return Err(AuthHttpError(err));
        }
    };
    if let Err(err) = revoke_existing_cookie_session(service, headers, ctx).await {
        revoke_uncommitted_session(service, &issued.session.session_id).await;
        return Err(AuthHttpError(err));
    }
    let mut resp = Json(issued.principal).into_response();
    resp.headers_mut().append(SET_COOKIE, cookie_val);
    Ok(resp)
}

// ── Core Handlers ──────────────────────────────────────────────────────────

async fn handle_providers<S>(State(state): State<S>) -> Result<Json<ActiveProvidersInfo>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let info = auth_state.service.active_providers_async().await?;
    Ok(Json(info))
}

async fn handle_me<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<Principal>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    // Missing session cookie/bearer on `GET /auth/me` is normal during SPA bootstrap and
    // must not flood SIEM with severity-6 `AUTH_ACCESS_DENIED` alerts. Invalid/forged tokens
    // ARE still audited below.
    let Some(token) = extract_session_token(&headers, &auth_state.service.config().session.cookie_name) else {
        return Err(AuthHttpError(AuthError::Unauthorized));
    };
    match authenticate_request_token(&auth_state.service, &token).await {
        Ok(principal) => Ok(Json(principal)),
        Err(err) => {
            if matches!(err, AuthError::Unauthorized) {
                let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
                emit_access_denied(&auth_state.service, &ctx, "invalid_or_expired_session").await;
            }
            Err(AuthHttpError(err))
        }
    }
}

async fn handle_logout<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Response, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await?;
    if let Some(token) = extract_session_token(&headers, &auth_state.service.config().session.cookie_name) {
        auth_state.service.logout(&token, &ctx).await?;
    }
    let clear = build_clear_session_cookie_header(&auth_state.service)?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().append(SET_COOKIE, clear);
    if extract_cookie_value(&headers, &auth_state.http_config.csrf_cookie_name).is_some()
        && let Ok(clear_csrf) = build_clear_csrf_cookie_header(&auth_state.service, &auth_state.http_config)
    {
        resp.headers_mut().append(SET_COOKIE, clear_csrf);
    }
    Ok(resp)
}

#[derive(Serialize)]
struct LogoutAllResponse {
    revoked_sessions: u64,
}

#[cfg(any(
    feature = "local",
    feature = "ldap",
    feature = "totp",
    feature = "oidc",
    feature = "kz",
    feature = "saml",
    feature = "webauthn"
))]
async fn revoke_existing_cookie_session(
    service: &AuthService,
    headers: &HeaderMap,
    ctx: &RequestContext,
) -> Result<(), AuthError> {
    if let Some(old_token) = extract_cookie_value(headers, &service.config().session.cookie_name) {
        service.logout(&old_token, ctx).await?;
    }
    Ok(())
}

/// Validates that `raw` is a safe same-origin relative redirect path (printable ASCII, starts with
/// single `/`, no `//`, `/\`, or path backslashes, max 2048 bytes). Prevents open-redirect attacks.
#[must_use]
pub fn is_safe_relative_redirect(raw: &str) -> bool {
    if raw.len() > 2048 || !raw.starts_with('/') || raw.starts_with("//") || raw.starts_with("/\\") {
        return false;
    }
    if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    let path_part = raw.split(['?', '#']).next().unwrap_or(raw);
    !path_part.contains('\\')
}

async fn handle_logout_all<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Response, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await?;
    let principal = authenticate_interactive_principal(&auth_state, &headers, &ctx).await?;
    let revoked_sessions = auth_state.service.logout_all(&principal.user_id, Some(principal.username), &ctx).await?;
    let clear = build_clear_session_cookie_header(&auth_state.service)?;
    let mut resp = Json(LogoutAllResponse { revoked_sessions }).into_response();
    resp.headers_mut().append(SET_COOKIE, clear);
    if extract_cookie_value(&headers, &auth_state.http_config.csrf_cookie_name).is_some()
        && let Ok(clear_csrf) = build_clear_csrf_cookie_header(&auth_state.service, &auth_state.http_config)
    {
        resp.headers_mut().append(SET_COOKIE, clear_csrf);
    }
    Ok(resp)
}

// ── Local / LDAP Login Handler ─────────────────────────────────────────────

#[cfg(any(feature = "local", feature = "ldap"))]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    password: String,
    /// Optional explicit provider selector: `"local"` or `"ldap"`.
    #[serde(default)]
    provider: Option<String>,
}

#[cfg(any(feature = "local", feature = "ldap"))]
async fn handle_login<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<LoginRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON login payload"),
    };
    if body.username.len() > MAX_USERNAME_BYTES || body.password.len() > MAX_PASSWORD_BYTES {
        return bad_request_response("Login field exceeds maximum allowed length");
    }
    let now = crate::crypto::now_unix_secs();
    if let Err(err) = auth_state.service.check_ip_rate_limit(&ctx, now) {
        return AuthHttpError(err).into_response();
    }
    let password = SecretString::new(body.password.clone());

    let issued_res = match body.provider.as_deref() {
        #[cfg(feature = "local")]
        Some("local") => {
            // Break-glass local login MUST NOT depend on dynamic OIDC/LDAP resolvers.
            if auth_state.service.active_providers().local {
                auth_state.service.login_local_inner(&body.username, password, &ctx, now).await
            } else {
                emit_access_denied(&auth_state.service, &ctx, "local_provider_disabled").await;
                Err(AuthError::Forbidden("local login provider is disabled".into()))
            }
        }
        #[cfg(feature = "ldap")]
        Some("ldap") => match auth_state.service.has_ldap_providers().await {
            Ok(true) => auth_state.service.login_ldap_inner(&body.username, password, &ctx, now).await,
            Ok(false) => {
                emit_access_denied(&auth_state.service, &ctx, "ldap_provider_not_configured").await;
                Err(AuthError::Forbidden("LDAP login provider is not configured".into()))
            }
            Err(err) => Err(err),
        },
        #[cfg(feature = "ldap")]
        Some(slug) => {
            match auth_state.service.login_ldap_provider_if_exists(slug, &body.username, password, &ctx, now).await {
                Ok(Some(issued)) => Ok(issued),
                Ok(None) => {
                    emit_access_denied(&auth_state.service, &ctx, "unsupported_login_provider").await;
                    Err(AuthError::Forbidden("unsupported login provider".into()))
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(not(feature = "ldap"))]
        Some(_) => {
            emit_access_denied(&auth_state.service, &ctx, "unsupported_login_provider").await;
            Err(AuthError::Forbidden("unsupported login provider".into()))
        }
        None => {
            #[cfg(all(feature = "ldap", feature = "local"))]
            {
                let local_enabled = auth_state.service.active_providers().local;
                match auth_state.service.has_ldap_providers().await {
                    Ok(false) if !local_enabled => {
                        emit_access_denied(&auth_state.service, &ctx, "no_password_provider_enabled").await;
                        Err(AuthError::Forbidden("no password login provider is enabled".into()))
                    }
                    Ok(false) => auth_state.service.login_local_inner(&body.username, password, &ctx, now).await,
                    Ok(true) => auth_state.service.login_ldap_or_local_inner(&body.username, password, &ctx, now).await,
                    Err(err) => Err(err),
                }
            }
            #[cfg(all(feature = "local", not(feature = "ldap")))]
            {
                if auth_state.service.active_providers().local {
                    auth_state.service.login_local_inner(&body.username, password, &ctx, now).await
                } else {
                    emit_access_denied(&auth_state.service, &ctx, "local_provider_disabled").await;
                    Err(AuthError::Forbidden("local login provider is disabled".into()))
                }
            }
            #[cfg(all(feature = "ldap", not(feature = "local")))]
            {
                match auth_state.service.has_ldap_providers().await {
                    Ok(true) => auth_state.service.login_ldap_inner(&body.username, password, &ctx, now).await,
                    Ok(false) => {
                        emit_access_denied(&auth_state.service, &ctx, "ldap_provider_not_configured").await;
                        Err(AuthError::Forbidden("LDAP login provider is not configured".into()))
                    }
                    Err(err) => Err(err),
                }
            }
        }
    };

    let issued = match issued_res {
        Ok(s) => s,
        Err(e) => return AuthHttpError(e).into_response(),
    };
    match finalize_session_json_response(&auth_state.service, &headers, &ctx, issued).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

// ── Local Password Change Handler ──────────────────────────────────────────

#[cfg(feature = "local")]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

#[cfg(feature = "local")]
async fn handle_change_password<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<ChangePasswordRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON password change payload"),
    };
    if body.current_password.len() > MAX_PASSWORD_BYTES || body.new_password.len() > MAX_PASSWORD_BYTES {
        return bad_request_response("Password field exceeds maximum allowed length");
    }
    let current = SecretString::new(body.current_password.clone());
    let new_pw = SecretString::new(body.new_password.clone());
    let issued = match auth_state.service.change_password(&principal, current, new_pw, &ctx).await {
        Ok(s) => s,
        Err(err) => return AuthHttpError(err).into_response(),
    };
    let cookie_val = match build_session_cookie_header(&auth_state.service, issued.token.expose()) {
        Ok(v) => v,
        Err(err) => {
            revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
            return AuthHttpError(err).into_response();
        }
    };
    let mut resp = Json(issued.principal).into_response();
    resp.headers_mut().append(SET_COOKIE, cookie_val);
    resp
}

// ── TOTP MFA Verify & Management Handlers ──────────────────────────────────

#[cfg(feature = "totp")]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MfaVerifyRequest {
    /// Optional when the browser carries the `HttpOnly` MFA challenge cookie set by OIDC callback redirect.
    #[serde(default)]
    challenge_token: Option<String>,
    code: String,
}

#[cfg(feature = "totp")]
fn build_clear_oidc_mfa_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    let mut builder = Cookie::build((http_cfg.oidc_mfa_cookie_name.clone(), String::new()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(SameSite::Lax)
        .path(cfg.cookie_path.clone())
        .max_age(cookie::time::Duration::seconds(0));
    if let Some(domain) = &cfg.cookie_domain {
        builder = builder.domain(domain.clone());
    }
    let cookie = builder.build();
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

#[cfg(feature = "totp")]
async fn handle_mfa_verify<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<MfaVerifyRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON MFA payload"),
    };
    let cookie_token = extract_cookie_value(&headers, &auth_state.http_config.oidc_mfa_cookie_name);
    let had_mfa_cookie = cookie_token.is_some();
    let challenge_token =
        zeroize::Zeroizing::new(match body.challenge_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(tok) => tok.to_owned(),
            None => match cookie_token {
                Some(ck) => ck,
                None => return bad_request_response("Missing MFA challenge token"),
            },
        });
    if challenge_token.len() > MAX_TOKEN_FIELD_BYTES || body.code.len() > MAX_MFA_CODE_BYTES {
        return bad_request_response("MFA field exceeds maximum allowed length");
    }
    let issued = match auth_state.service.verify_mfa(&challenge_token, &body.code, &ctx).await {
        Ok(s) => s,
        Err(e) => {
            let clear_cookie = had_mfa_cookie && matches!(e, AuthError::InvalidChallenge);
            let mut resp = AuthHttpError(e).into_response();
            if clear_cookie
                && let Ok(clear) = build_clear_oidc_mfa_cookie_header(&auth_state.service, &auth_state.http_config)
            {
                resp.headers_mut().append(SET_COOKIE, clear);
            }
            return resp;
        }
    };
    match finalize_session_json_response(&auth_state.service, &headers, &ctx, issued).await {
        Ok(mut resp) => {
            if had_mfa_cookie
                && let Ok(clear) = build_clear_oidc_mfa_cookie_header(&auth_state.service, &auth_state.http_config)
            {
                resp.headers_mut().append(SET_COOKIE, clear);
            }
            resp
        }
        Err(err) => err.into_response(),
    }
}

#[cfg(feature = "totp")]
#[derive(Serialize)]
struct MfaSetupResponse {
    secret_base32: String,
    otpauth_uri: String,
}

#[cfg(feature = "totp")]
async fn handle_mfa_setup<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<MfaSetupResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, true).await?;
    auth_state.service.check_ip_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    let principal = authenticate_interactive_principal(&auth_state, &headers, &ctx).await?;
    let enroll = auth_state.service.begin_totp_enrollment(&principal.user_id).await?;
    Ok(Json(MfaSetupResponse {
        secret_base32: enroll.secret_base32.expose().to_owned(),
        otpauth_uri: enroll.otpauth_uri.expose().to_owned(),
    }))
}

#[cfg(feature = "totp")]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MfaConfirmRequest {
    code: String,
}

#[cfg(feature = "totp")]
#[derive(Serialize)]
struct MfaConfirmResponse {
    recovery_codes: Vec<String>,
}

#[cfg(feature = "totp")]
async fn handle_mfa_confirm<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<MfaConfirmRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON MFA confirm payload"),
    };
    if body.code.len() > MAX_MFA_CODE_BYTES {
        return bad_request_response("MFA code exceeds maximum allowed length");
    }
    match auth_state.service.confirm_totp_enrollment_and_issue_recovery_codes(&principal, &body.code, &ctx).await {
        Ok(codes) => {
            Json(MfaConfirmResponse { recovery_codes: codes.into_iter().map(|c| c.expose().to_owned()).collect() })
                .into_response()
        }
        Err(err) => AuthHttpError(err).into_response(),
    }
}

#[cfg(feature = "totp")]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct MfaDisableRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[cfg(feature = "totp")]
async fn handle_mfa_disable<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<MfaDisableRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON MFA disable payload"),
    };
    if body.password.as_ref().is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
        || body.code.as_ref().is_some_and(|c| c.len() > MAX_MFA_CODE_BYTES)
    {
        return bad_request_response("MFA disable field exceeds maximum allowed length");
    }
    let password = body.password.as_deref().filter(|s| !s.is_empty()).map(SecretString::new);
    match auth_state.service.disable_totp(&principal, password, body.code.as_deref(), &ctx).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => AuthHttpError(err).into_response(),
    }
}

// ── Scoped API Token Handlers (`feature = "api-tokens"`) ───────────────────

#[cfg(feature = "api-tokens")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApiTokenRequest {
    name: String,
    scopes: BTreeSet<String>,
    #[serde(default)]
    expires_at: Option<i64>,
}

#[cfg(feature = "api-tokens")]
#[derive(Serialize)]
struct CreateApiTokenResponse {
    token: String,
    metadata: ApiTokenSummary,
}

#[cfg(feature = "api-tokens")]
async fn handle_list_api_tokens<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<Vec<ApiTokenSummary>>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let principal = authenticate_interactive_principal(&auth_state, &headers, &ctx).await?;
    let tokens = auth_state.service.list_api_tokens(&principal).await?;
    Ok(Json(tokens))
}

#[cfg(feature = "api-tokens")]
async fn handle_create_api_token<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<CreateApiTokenRequest>, JsonRejection>,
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
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON API token create payload"),
    };
    match auth_state.service.create_api_token(&principal, &body.name, body.scopes, body.expires_at, &ctx).await {
        Ok(issued) => (
            StatusCode::CREATED,
            Json(CreateApiTokenResponse { token: issued.token.expose().to_owned(), metadata: issued.metadata }),
        )
            .into_response(),
        Err(err) => AuthHttpError(err).into_response(),
    }
}

#[cfg(feature = "api-tokens")]
async fn handle_revoke_api_token<S>(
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
    match auth_state.service.revoke_api_token(&principal, &id, false, &ctx).await {
        Ok(Some(summary)) => Json(summary).into_response(),
        Ok(None) => not_found_response("API token not found"),
        Err(err) => AuthHttpError(err).into_response(),
    }
}

// ── OIDC Handlers ──────────────────────────────────────────────────────────

#[cfg(any(feature = "oidc", feature = "saml"))]
fn auth_cookie_path(mount_prefix: &str) -> String {
    let normalized = crate::normalize_mount_prefix(mount_prefix);
    if normalized.is_empty() { "/".to_owned() } else { normalized }
}

#[cfg(feature = "oidc")]
fn oidc_cookie_path(mount_prefix: &str) -> String {
    auth_cookie_path(mount_prefix)
}

#[cfg(feature = "oidc")]
fn build_oidc_mfa_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
    challenge_token: &str,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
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
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

#[cfg(feature = "oidc")]
fn oidc_error_response(http_cfg: &AuthHttpConfig, err: AuthError) -> Response {
    if let Some(ref path) = http_cfg.oidc_error_redirect_path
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

/// Builds the `HttpOnly` OIDC browser state-binding `Set-Cookie` header.
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
#[cfg(feature = "oidc")]
pub fn build_oidc_state_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
    state_hash: &str,
    max_age_secs: i64,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    let cookie = Cookie::build((http_cfg.oidc_state_cookie_name.clone(), state_hash.to_owned()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(SameSite::Lax)
        .path(oidc_cookie_path(&http_cfg.mount_prefix))
        .max_age(cookie::time::Duration::seconds(max_age_secs.max(0)))
        .build();
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

/// Builds a `Set-Cookie` header that clears the OIDC state-binding cookie (`Max-Age=0`).
///
/// # Errors
/// Returns [`AuthError::Config`] if the formatted `Set-Cookie` header value is invalid.
#[cfg(feature = "oidc")]
pub fn build_clear_oidc_state_cookie_header(
    service: &AuthService,
    http_cfg: &AuthHttpConfig,
) -> Result<HeaderValue, AuthError> {
    let cfg = &service.config().session;
    let cookie = Cookie::build((http_cfg.oidc_state_cookie_name.clone(), String::new()))
        .http_only(true)
        .secure(cfg.cookie_secure)
        .same_site(SameSite::Lax)
        .path(oidc_cookie_path(&http_cfg.mount_prefix))
        .max_age(cookie::time::Duration::seconds(0))
        .build();
    HeaderValue::from_str(&cookie.to_string()).map_err(|e| AuthError::config_with_source("invalid cookie header", e))
}

#[cfg(feature = "oidc")]
fn with_clear_oidc_state_cookie(mut resp: Response, service: &AuthService, http_cfg: &AuthHttpConfig) -> Response {
    if let Ok(clear) = build_clear_oidc_state_cookie_header(service, http_cfg) {
        resp.headers_mut().append(SET_COOKIE, clear);
    }
    resp
}

#[cfg(feature = "oidc")]
fn sanitize_audit_fragment(raw: &str, max_chars: usize) -> String {
    raw.chars().filter(|c| !c.is_control()).take(max_chars).collect()
}

#[cfg(feature = "oidc")]
#[derive(Deserialize)]
struct OidcStartQuery {
    #[serde(default)]
    redirect_to: Option<String>,
}

#[cfg(feature = "oidc")]
async fn handle_oidc_start<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(provider): Path<String>,
    headers: HeaderMap,
    query_res: Result<Query<OidcStartQuery>, axum::extract::rejection::QueryRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = auth_state.service.check_ip_rate_limit(&ctx, crate::crypto::now_unix_secs()) {
        return AuthHttpError(err).into_response();
    }
    let challenge_ttl_secs = match auth_state.service.oidc_provider_challenge_ttl_secs(&provider).await {
        Ok(Some(ttl)) => ttl,
        Ok(None) => {
            emit_access_denied(&auth_state.service, &ctx, "unknown_oidc_provider").await;
            return AuthHttpError(AuthError::Forbidden("unknown OIDC provider".into())).into_response();
        }
        Err(err) => return AuthHttpError(err).into_response(),
    };
    let Ok(Query(query)) = query_res else {
        return bad_request_response("Malformed OIDC start query parameters");
    };
    // Reject open redirects: allow only safe printable-ASCII relative paths.
    let safe_redirect = query.redirect_to.filter(|r| is_safe_relative_redirect(r));
    let start = match auth_state.service.start_oidc_login(&provider, safe_redirect).await {
        Ok(s) => s,
        Err(e) => return AuthHttpError(e).into_response(),
    };
    let state_hash = crate::providers::oidc::oidc_state_cookie_hash(&provider, start.state.expose());
    let state_cookie = match build_oidc_state_cookie_header(
        &auth_state.service,
        &auth_state.http_config,
        &state_hash,
        challenge_ttl_secs,
    ) {
        Ok(v) => v,
        Err(e) => return AuthHttpError(e).into_response(),
    };
    let mut resp = Redirect::temporary(&start.authorization_url).into_response();
    resp.headers_mut().append(SET_COOKIE, state_cookie);
    resp
}

#[cfg(feature = "oidc")]
#[derive(Deserialize)]
struct OidcCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[cfg(feature = "oidc")]
async fn audit_oidc_failure_logged(
    service: &AuthService,
    provider: &str,
    reason: &str,
    idp_error: Option<&str>,
    ctx: &RequestContext,
) {
    if let Err(err) = service.audit_oidc_failure(provider, reason, idp_error, ctx).await {
        tracing::warn!(provider, reason, error = %err, "failed to record OIDC failure audit event");
    }
}

#[cfg(feature = "oidc")]
#[expect(
    clippy::too_many_lines,
    reason = "OIDC callback handler covering error redirect, CSRF binding, MFA, and session cookies"
)]
async fn handle_oidc_callback<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(provider): Path<String>,
    headers: HeaderMap,
    query_res: Result<Query<OidcCallbackQuery>, axum::extract::rejection::QueryRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    let now = crate::crypto::now_unix_secs();
    if let Err(err) = auth_state.service.check_ip_rate_limit(&ctx, now) {
        return AuthHttpError(err).into_response();
    }

    // Reject unknown providers with 403 Forbidden (never 500) without disturbing any valid state cookie.
    match auth_state.service.oidc_provider_challenge_ttl_secs(&provider).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            emit_access_denied(&auth_state.service, &ctx, "unknown_oidc_provider").await;
            return AuthHttpError(AuthError::Forbidden("unknown OIDC provider".into())).into_response();
        }
        Err(err) => return AuthHttpError(err).into_response(),
    }

    let Ok(Query(query)) = query_res else {
        audit_oidc_failure_logged(&auth_state.service, &provider, "oidc_callback_malformed_query", None, &ctx).await;
        return oidc_error_response(&auth_state.http_config, AuthError::InvalidChallenge);
    };

    // Gracefully handle standard OIDC / OAuth 2.0 IdP error redirects (`?error=...&error_description=...`).
    if let Some(raw_err) = query.error.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // Only discard server-side state AND clear the state cookie when the caller holds the matching
        // state cookie for this provider (prevents cross-site GET DoS from wiping an in-flight login).
        let mut cookie_matches = false;
        if let Some(st) = query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let expected_hash = crate::providers::oidc::oidc_state_cookie_hash(&provider, st);
            cookie_matches = extract_cookie_value(&headers, &auth_state.http_config.oidc_state_cookie_name)
                .is_some_and(|ck| crate::crypto::ct_eq(ck.as_bytes(), expected_hash.as_bytes()));
            if cookie_matches && let Err(err) = auth_state.service.discard_oidc_state(&provider, st).await {
                tracing::warn!(provider, error = %err, "failed to discard OIDC state on IdP error");
            }
        }
        let safe_err = sanitize_audit_fragment(raw_err, 128);
        let reason = match query.error_description.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(desc) => format!("oidc_idp_error: {safe_err} ({})", sanitize_audit_fragment(desc, 256)),
            None => format!("oidc_idp_error: {safe_err}"),
        };
        audit_oidc_failure_logged(&auth_state.service, &provider, &reason, Some(&safe_err), &ctx).await;
        let auth_err = match raw_err {
            "server_error" | "temporarily_unavailable" => {
                AuthError::provider_unavailable(format!("OIDC IdP returned error: {safe_err}"))
            }
            _ => AuthError::InvalidCredentials,
        };
        let resp = oidc_error_response(&auth_state.http_config, auth_err);
        return if cookie_matches {
            with_clear_oidc_state_cookie(resp, &auth_state.service, &auth_state.http_config)
        } else {
            resp
        };
    }

    let (Some(code), Some(cb_state)) = (
        query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        audit_oidc_failure_logged(&auth_state.service, &provider, "oidc_callback_missing_code_or_state", None, &ctx)
            .await;
        return oidc_error_response(&auth_state.http_config, AuthError::InvalidChallenge);
    };

    // Login CSRF defense: verify browser-bound HttpOnly state cookie matches SHA-256("{provider}:{state}")
    // in constant time BEFORE consuming the server-side challenge or calling the IdP token endpoint.
    // Do NOT clear `unbatch_oidc_state` on mismatch so cross-site probes cannot abort a legitimate login.
    let expected_state_hash = crate::providers::oidc::oidc_state_cookie_hash(&provider, cb_state);
    let state_cookie_ok = extract_cookie_value(&headers, &auth_state.http_config.oidc_state_cookie_name)
        .is_some_and(|ck| crate::crypto::ct_eq(ck.as_bytes(), expected_state_hash.as_bytes()));
    if !state_cookie_ok {
        audit_oidc_failure_logged(&auth_state.service, &provider, "oidc_state_cookie_mismatch", None, &ctx).await;
        return oidc_error_response(&auth_state.http_config, AuthError::InvalidChallenge);
    }

    let (issued, redirect_to) = match auth_state
        .service
        .complete_oidc_callback_inner(&provider, code, cb_state, &ctx, now)
        .await
    {
        Ok(res) => res,
        Err(AuthError::MfaRequired { challenge_token }) => {
            if let Some(ref mfa_path) = auth_state.http_config.oidc_mfa_redirect_path
                && is_safe_relative_redirect(mfa_path)
                && let Ok(loc_val) = HeaderValue::from_str(mfa_path)
                && let Ok(mfa_cookie) =
                    build_oidc_mfa_cookie_header(&auth_state.service, &auth_state.http_config, challenge_token.expose())
            {
                let mut resp = StatusCode::SEE_OTHER.into_response();
                resp.headers_mut().insert(LOCATION, loc_val);
                resp.headers_mut().append(SET_COOKIE, mfa_cookie);
                return with_clear_oidc_state_cookie(resp, &auth_state.service, &auth_state.http_config);
            }
            return with_clear_oidc_state_cookie(
                AuthHttpError(AuthError::MfaRequired { challenge_token }).into_response(),
                &auth_state.service,
                &auth_state.http_config,
            );
        }
        Err(err) => {
            return with_clear_oidc_state_cookie(
                oidc_error_response(&auth_state.http_config, err),
                &auth_state.service,
                &auth_state.http_config,
            );
        }
    };

    let target = redirect_to
        .filter(|r| is_safe_relative_redirect(r))
        .unwrap_or_else(|| auth_state.http_config.default_post_login_redirect.clone());
    // Validate `Location` and `Set-Cookie` BEFORE revoking the previous cookie session so a
    // misconfigured response never destroys the caller's old session or leaks an active new session.
    let location_val = match HeaderValue::from_str(&target) {
        Ok(v) => v,
        Err(e) => {
            revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
            return with_clear_oidc_state_cookie(
                AuthHttpError(AuthError::config_with_source("invalid post-login redirect URI", e)).into_response(),
                &auth_state.service,
                &auth_state.http_config,
            );
        }
    };
    let cookie_val = match build_session_cookie_header(&auth_state.service, issued.token.expose()) {
        Ok(v) => v,
        Err(err) => {
            revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
            return with_clear_oidc_state_cookie(
                AuthHttpError(err).into_response(),
                &auth_state.service,
                &auth_state.http_config,
            );
        }
    };
    if let Err(err) = revoke_existing_cookie_session(&auth_state.service, &headers, &ctx).await {
        revoke_uncommitted_session(&auth_state.service, &issued.session.session_id).await;
        return with_clear_oidc_state_cookie(
            AuthHttpError(err).into_response(),
            &auth_state.service,
            &auth_state.http_config,
        );
    }
    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
    resp.headers_mut().insert(LOCATION, location_val);
    resp.headers_mut().append(SET_COOKIE, cookie_val);
    with_clear_oidc_state_cookie(resp, &auth_state.service, &auth_state.http_config)
}

// ── KZ NCA EDS Handlers (NCALayer + eGov Mobile QR) ────────────────────────

#[cfg(feature = "kz")]
async fn require_kz_enabled(
    auth_state: &AuthHttpState,
    ctx: &RequestContext,
    egov_qr: bool,
) -> Result<(), AuthHttpError> {
    let active = auth_state.service.active_providers();
    let enabled = if egov_qr { active.kz_egov_qr } else { active.kz_ncalayer };
    if !enabled {
        emit_access_denied(&auth_state.service, ctx, "kz_eds_not_configured").await;
        return Err(AuthHttpError(AuthError::Forbidden("KZ EDS provider is not configured".into())));
    }
    Ok(())
}

#[cfg(feature = "kz")]
async fn handle_kz_ncalayer_challenge<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<crate::providers::kz::ncalayer::NcaLayerChallengeResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await?;
    auth_state.service.check_ip_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    require_kz_enabled(&auth_state, &ctx, false).await?;
    let resp = auth_state.service.kz_ncalayer_challenge().await?;
    Ok(Json(resp))
}

#[cfg(feature = "kz")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NcaLayerVerifyRequest {
    challenge_id: String,
    cms_b64: String,
}

#[cfg(feature = "kz")]
async fn handle_kz_ncalayer_verify<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body_res: Result<Json<NcaLayerVerifyRequest>, JsonRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await {
        return err.into_response();
    }
    if let Err(err) = require_kz_enabled(&auth_state, &ctx, false).await {
        return err.into_response();
    }
    let Json(body) = match body_res {
        Ok(b) => b,
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON NCALayer verify payload"),
    };
    if body.challenge_id.len() > MAX_TOKEN_FIELD_BYTES {
        return bad_request_response("challenge_id exceeds maximum allowed length");
    }
    let issued = match auth_state.service.kz_ncalayer_verify(&body.challenge_id, &body.cms_b64, &ctx).await {
        Ok(s) => s,
        Err(e) => return AuthHttpError(e).into_response(),
    };
    match finalize_session_json_response(&auth_state.service, &headers, &ctx, issued).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_init<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Result<Json<crate::providers::kz::egov_qr::EgovQrInitResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await?;
    auth_state.service.check_ip_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    require_kz_enabled(&auth_state, &ctx, true).await?;
    let resp = auth_state.service.kz_egov_qr_init(&auth_state.http_config.mount_prefix).await?;
    Ok(Json(resp))
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_meta<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<crate::providers::kz::egov_qr::EgovQrMetaResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    auth_state.service.check_polling_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    require_kz_enabled(&auth_state, &ctx, true).await?;
    let resp = auth_state.service.kz_egov_qr_meta(&id, &auth_state.http_config.mount_prefix).await?;
    Ok(Json(resp))
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_get_data<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<crate::providers::kz::egov_qr::EgovQrDataResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    auth_state.service.check_polling_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    require_kz_enabled(&auth_state, &ctx, true).await?;
    let resp = auth_state.service.kz_egov_qr_data(&id).await?;
    Ok(Json(resp))
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_put_data<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    body_res: Result<Json<crate::providers::kz::egov_qr::EgovQrPutDataRequest>, JsonRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    // Note: PUT /data is called by the eGov Mobile app (not the browser), so no browser CSRF check.
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = require_kz_enabled(&auth_state, &ctx, true).await {
        return err.into_response();
    }
    let Json(body) = match body_res {
        Ok(b) => b,
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON eGov QR sign payload"),
    };
    match auth_state.service.kz_egov_qr_put_data(&id, body, &ctx).await {
        Ok(status) => Json(serde_json::json!({ "status": status })).into_response(),
        Err(e) => AuthHttpError(e).into_response(),
    }
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_status<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<crate::providers::kz::egov_qr::EgovQrStatusResponse>, AuthHttpError>
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    auth_state.service.check_polling_rate_limit(&ctx, crate::crypto::now_unix_secs())?;
    require_kz_enabled(&auth_state, &ctx, true).await?;
    let resp = auth_state.service.kz_egov_qr_status(&id).await?;
    Ok(Json(resp))
}

#[cfg(feature = "kz")]
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct EgovQrExchangeRequest {
    exchange_token: String,
}

#[cfg(feature = "kz")]
async fn handle_kz_egov_qr_exchange<S>(
    State(state): State<S>,
    PeerIp(peer_ip): PeerIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    body_res: Result<Json<EgovQrExchangeRequest>, JsonRejection>,
) -> Response
where
    AuthHttpState: FromRef<S>,
{
    let auth_state = AuthHttpState::from_ref(&state);
    let ctx = request_context(&headers, &auth_state.http_config, peer_ip);
    if let Err(err) = verify_csrf_and_audit(&auth_state, &headers, &ctx, false).await {
        return err.into_response();
    }
    if let Err(err) = require_kz_enabled(&auth_state, &ctx, true).await {
        return err.into_response();
    }
    let Json(body) = match body_res {
        Ok(b) => b,
        Err(rej) => return json_rejection_response(&rej, "Malformed JSON eGov QR exchange payload"),
    };
    if body.exchange_token.len() > MAX_TOKEN_FIELD_BYTES {
        return bad_request_response("exchange_token exceeds maximum allowed length");
    }
    let issued = match auth_state.service.kz_egov_qr_exchange(&id, &body.exchange_token, &ctx).await {
        Ok(s) => s,
        Err(e) => return AuthHttpError(e).into_response(),
    };
    match finalize_session_json_response(&auth_state.service, &headers, &ctx, issued).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_same_origin_enforces_host_or_expected_origin_and_fails_closed() {
        let mut h = HeaderMap::new();
        // Missing Origin and Referer is allowed (paired with CSRF token check).
        assert!(verify_same_origin(&h, None).is_ok());

        h.insert(HOST, HeaderValue::from_static("app.example.com:8443"));
        h.insert(ORIGIN, HeaderValue::from_static("https://app.example.com:8443"));
        assert!(verify_same_origin(&h, None).is_ok());

        h.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(verify_same_origin(&h, None).is_err());
        assert!(verify_same_origin(&h, Some("https://evil.example")).is_ok());
        assert!(verify_same_origin(&h, Some("http://evil.example")).is_err());
        assert!(matches!(verify_same_origin(&h, Some("not-a-url")), Err(AuthError::Config { .. })));

        // Null origin and embedded userinfo rejected.
        h.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(verify_same_origin(&h, None).is_err());
        h.insert(ORIGIN, HeaderValue::from_static("https://app.example.com@evil.example"));
        assert!(verify_same_origin(&h, None).is_err());

        // Duplicate Origin headers rejected.
        h.insert(ORIGIN, HeaderValue::from_static("https://app.example.com:8443"));
        h.append(ORIGIN, HeaderValue::from_static("https://app.example.com:8443"));
        assert!(verify_same_origin(&h, None).is_err());

        // Missing Host fails closed when expected_origin is None.
        let mut no_host = HeaderMap::new();
        no_host.insert(ORIGIN, HeaderValue::from_static("https://app.example.com"));
        assert!(verify_same_origin(&no_host, None).is_err());

        // Fallback to Referer works and rejects duplicate Referer headers.
        let mut ref_only = HeaderMap::new();
        ref_only.insert(HOST, HeaderValue::from_static("app.example.com"));
        ref_only.insert(REFERER, HeaderValue::from_static("https://app.example.com/login?next=/"));
        assert!(verify_same_origin(&ref_only, None).is_ok());
        ref_only.append(REFERER, HeaderValue::from_static("https://app.example.com/other"));
        assert!(verify_same_origin(&ref_only, None).is_err());
    }
}
