use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{ct_eq, generate_opaque_token, now_unix_secs, pkce_s256_challenge, sha256_hex};
use crate::error::AuthError;
use crate::principal::SecretString;
use crate::store::ChallengeStore;
use crate::tls::build_reqwest_client;

pub const OIDC_CHALLENGE_KIND: &str = "oidc_auth_state";
const DEFAULT_CHALLENGE_TTL_SECS: i64 = 600;
const DEFAULT_JWKS_REFRESH_COOLDOWN_SECS: i64 = 10;
const DEFAULT_METADATA_TTL_SECS: i64 = 3600;
const MAX_OIDC_HTTP_BODY_BYTES: usize = 1024 * 1024; // 1 MiB

/// Returns the provider-scoped `ChallengeStore` kind for OIDC state isolation.
#[must_use]
pub fn oidc_challenge_kind(provider: &str) -> String {
    format!("{OIDC_CHALLENGE_KIND}:{provider}")
}

/// Computes the hashed `ChallengeStore` key for an OIDC `state` token (avoids storing raw secrets in DB).
#[must_use]
pub fn oidc_state_storage_key(state: &str) -> String {
    sha256_hex(state.as_bytes())
}

/// Computes the provider-bound Login CSRF cookie value (`SHA-256("{provider}:{state}")`).
#[must_use]
pub fn oidc_state_cookie_hash(provider: &str, state: &str) -> String {
    sha256_hex(format!("{provider}:{state}").as_bytes())
}

/// Client authentication method at the OIDC `token_endpoint` (RFC 6749 §2.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenEndpointAuthMethod {
    /// HTTP Basic authentication (`Authorization: Basic ...`, RFC 6749 §2.3.1 — recommended default).
    #[default]
    ClientSecretBasic,
    /// `client_secret` sent in the `application/x-www-form-urlencoded` request body.
    ClientSecretPost,
}

impl fmt::Display for TokenEndpointAuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientSecretBasic => f.write_str("client_secret_basic"),
            Self::ClientSecretPost => f.write_str("client_secret_post"),
        }
    }
}

/// Configuration for an `OpenID` Connect Relying Party provider.
#[non_exhaustive]
#[derive(Clone)]
pub struct OidcProviderConfig {
    /// Logical provider name used in routes (`/auth/oidc/{name}/start`).
    pub name: String,
    /// Issuer URL (must be `https://` unless `allow_insecure_http` is `true`, no query/fragment).
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    /// Client authentication method for `token_endpoint` when `client_secret` is set.
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    pub redirect_uri: String,
    /// Scopes requested (must contain `"openid"`; defaults to `["openid", "profile", "email"]`).
    pub scopes: Vec<String>,
    /// Optional inline PEM CA certificates (combined with `SSL_CERT_FILE` if set).
    pub extra_ca_pem: Option<String>,
    /// HTTP timeout for discovery, JWKS, and token exchange.
    pub http_timeout_secs: u64,
    /// Claim used for `Principal::username` (default `"preferred_username"`, fallback `"sub"`).
    pub username_claim: String,
    /// Claim used for `Principal::email` (default `"email"`).
    pub email_claim: String,
    /// Only trust the `email` claim when `email_verified == true` (default `true`).
    pub require_email_verified: bool,
    /// Claim used for `Principal::display_name` (default `"name"`).
    pub display_name_claim: String,
    /// Claim used for `Principal::groups` (default `"groups"`).
    pub groups_claim: String,
    /// Generic mapping from target `Principal.attributes` key -> OIDC ID token claim name.
    pub attribute_claims: BTreeMap<String, String>,
    /// Clock skew leeway in seconds for JWT `exp`/`nbf` validation (default 60s).
    pub clock_skew_secs: u64,
    /// Challenge TTL in seconds for `state`/PKCE/`nonce` (default 600s).
    pub challenge_ttl_secs: i64,
    /// Minimum seconds between JWKS refresh attempts on unknown `kid` (`DoS` protection).
    pub jwks_refresh_cooldown_secs: i64,
    /// TTL in seconds for cached OIDC discovery metadata (default 3600s).
    pub discovery_ttl_secs: i64,
    /// TTL in seconds for cached JWKS keys so revoked/rotated `IdP` keys expire promptly (default 3600s).
    pub jwks_ttl_secs: i64,
    /// Optional explicit RP-Initiated Logout endpoint overriding discovered `end_session_endpoint`.
    pub end_session_endpoint_override: Option<String>,
    /// Allow just-in-time provisioning of new `UserRecord` rows on first OIDC login (default `true`).
    /// Set `false` to restrict login strictly to pre-provisioned accounts.
    pub allow_jit_provisioning: bool,
    /// Allow plain `http://` issuer/redirect/discovered endpoints (default `false`; ONLY for local tests).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for OidcProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProviderConfig")
            .field("name", &self.name)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "[REDACTED]"))
            .field("token_endpoint_auth_method", &self.token_endpoint_auth_method)
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("require_email_verified", &self.require_email_verified)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("attribute_claims", &self.attribute_claims)
            .finish_non_exhaustive()
    }
}

impl OidcProviderConfig {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        issuer_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            client_secret: None,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            redirect_uri: redirect_uri.into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            extra_ca_pem: None,
            http_timeout_secs: 10,
            username_claim: "preferred_username".into(),
            email_claim: "email".into(),
            require_email_verified: true,
            display_name_claim: "name".into(),
            groups_claim: "groups".into(),
            attribute_claims: BTreeMap::new(),
            clock_skew_secs: 60,
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            jwks_refresh_cooldown_secs: DEFAULT_JWKS_REFRESH_COOLDOWN_SECS,
            discovery_ttl_secs: DEFAULT_METADATA_TTL_SECS,
            jwks_ttl_secs: DEFAULT_METADATA_TTL_SECS,
            end_session_endpoint_override: None,
            allow_jit_provisioning: true,
            allow_insecure_http: false,
        }
    }

    #[must_use]
    pub fn with_client_secret(mut self, secret: SecretString) -> Self {
        self.client_secret = Some(secret);
        self
    }

    #[must_use]
    pub fn with_end_session_endpoint_override(mut self, url: impl Into<String>) -> Self {
        self.end_session_endpoint_override = Some(url.into());
        self
    }

    #[must_use]
    pub fn with_allow_jit_provisioning(mut self, allow: bool) -> Self {
        self.allow_jit_provisioning = allow;
        self
    }

    #[must_use]
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

/// Connectivity probe summary returned by [`OidcProvider::probe`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProbeResult {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub has_end_session_endpoint: bool,
    pub latency_ms: u64,
}

#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredOidcState {
    provider: String,
    nonce: String,
    code_verifier: String,
    redirect_to: Option<String>,
}

impl fmt::Debug for StoredOidcState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredOidcState")
            .field("provider", &self.provider)
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("redirect_to", &self.redirect_to)
            .finish_non_exhaustive()
    }
}

/// Output of starting an OIDC Authorization Code + PKCE S256 flow.
#[non_exhaustive]
#[derive(Clone)]
pub struct OidcStartResult {
    pub authorization_url: String,
    pub state: SecretString,
    pub expires_at: i64,
}

impl fmt::Debug for OidcStartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcStartResult")
            .field("authorization_url", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Verified identity extracted from an OIDC ID token.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OidcVerifiedIdentity {
    pub provider: String,
    pub subject: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: BTreeSet<String>,
    pub attributes: BTreeMap<String, String>,
    /// RFC 8176 `amr` (Authentication Methods References) values parsed from the verified ID token.
    pub amr: Vec<String>,
    pub id_token_raw: SecretString,
    pub redirect_to: Option<String>,
}

impl OidcVerifiedIdentity {
    /// Returns `true` when the verified ID token's RFC 8176 `amr` claim asserts strong MFA
    /// (`mfa`, `hwk`, `otp`, `totp`, or `fido`, matched case-insensitively after trimming).
    ///
    /// Fail-closed (`false`) when `amr` is absent, empty, or contains only single-factor / weak
    /// methods such as `pwd`, `swk`, `sms`, `tel`, or `kba`.
    #[must_use]
    pub fn asserts_strong_mfa(&self) -> bool {
        self.amr
            .iter()
            .any(|m| matches!(m.trim().to_ascii_lowercase().as_str(), "mfa" | "hwk" | "otp" | "totp" | "fido"))
    }
}

#[derive(Debug, Default)]
struct CachedMetadata {
    discovery: Option<OidcDiscoveryDocument>,
    discovery_fetched_unix: i64,
    jwks: Option<Vec<Jwk>>,
    jwks_fetched_unix: i64,
    last_jwks_attempt_unix: i64,
}

/// OIDC Relying Party supporting Discovery, PKCE S256, TTL-bounded JWKS, singleflight refresh,
/// resilient per-key JWKS parsing (RFC 7517 §5), and strict asymmetric JWT verification.
pub struct OidcProvider {
    config: OidcProviderConfig,
    http: reqwest::Client,
    cache: RwLock<CachedMetadata>,
    discovery_refresh_lock: Mutex<()>,
    jwks_refresh_lock: Mutex<()>,
}

impl fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProvider").field("config", &self.config).finish_non_exhaustive()
    }
}

fn validate_oidc_url(
    raw: &str,
    allow_insecure_http: bool,
    field_name: &str,
    forbid_query: bool,
) -> Result<Url, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::config(format!("OIDC {field_name} cannot be empty")));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| AuthError::config_with_source(format!("invalid OIDC {field_name} URL '{trimmed}'"), e))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        other => {
            return Err(AuthError::config(format!(
                "OIDC {field_name} must use https:// (got '{other}://'); set allow_insecure_http=true only for local dev/tests"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(AuthError::config(format!("OIDC {field_name} must include a host")));
    }
    if forbid_query && (parsed.query().is_some() || parsed.fragment().is_some()) {
        return Err(AuthError::config(format!("OIDC {field_name} must not contain query or fragment")));
    }
    Ok(parsed)
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize, label: &str) -> Result<Vec<u8>, AuthError> {
    if let Some(cl) = resp.content_length()
        && cl > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(AuthError::provider_unavailable(format!(
            "OIDC {label} Content-Length {cl} exceeds {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AuthError::provider_unavailable_with_source(format!("OIDC {label} body read failed"), e))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AuthError::provider_unavailable(format!(
                "OIDC {label} response body exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

impl OidcProvider {
    /// Creates a new OIDC provider, validating URLs and building its HTTP client.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if the provider configuration, URLs, or custom CA PEM are invalid.
    pub fn new(mut config: OidcProviderConfig) -> Result<Self, AuthError> {
        // Guard against `jsonwebtoken 10.x` panicking if a downstream workspace unifies both
        // `jsonwebtoken/aws_lc_rs` and `jsonwebtoken/rust_crypto`. Respects any host-installed
        // provider because `OnceLock::set` is a no-op when already initialized.
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();

        if config.name.is_empty() || config.name != config.name.trim() || config.name.chars().any(char::is_control) {
            return Err(AuthError::config(
                "OIDC provider name cannot be empty, contain control characters, or have leading/trailing whitespace",
            ));
        }
        if config.client_id.trim().is_empty() {
            return Err(AuthError::config("OIDC client_id is required"));
        }
        if config.challenge_ttl_secs < 1 {
            return Err(AuthError::config("OIDC challenge_ttl_secs must be >= 1"));
        }
        config.issuer_url = String::from(config.issuer_url.trim());
        config.redirect_uri = String::from(config.redirect_uri.trim());
        config.end_session_endpoint_override =
            config.end_session_endpoint_override.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        validate_oidc_url(&config.issuer_url, config.allow_insecure_http, "issuer_url", true)?;
        validate_oidc_url(&config.redirect_uri, config.allow_insecure_http, "redirect_uri", false)?;
        if let Some(ref end_sess) = config.end_session_endpoint_override {
            validate_oidc_url(end_sess, config.allow_insecure_http, "end_session_endpoint_override", false)?;
        }
        let http =
            build_reqwest_client(config.extra_ca_pem.as_deref(), Duration::from_secs(config.http_timeout_secs.max(1)))?;
        Ok(Self {
            config,
            http,
            cache: RwLock::new(CachedMetadata::default()),
            discovery_refresh_lock: Mutex::new(()),
            jwks_refresh_lock: Mutex::new(()),
        })
    }

    pub fn config(&self) -> &OidcProviderConfig {
        &self.config
    }

    /// Executes a live OIDC Discovery and JWKS probe (bypassing the local cache, validating issuer,
    /// HTTPS endpoints, and live `jwks_uri` reachability) and returns metadata + latency.
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if discovery or JWKS retrieval or validation fails.
    pub async fn probe(&self) -> Result<OidcProbeResult, AuthError> {
        let started = std::time::Instant::now();
        let doc = self.fetch_discovery_live().await?;
        let _keys = self.fetch_jwks_live(&doc.jwks_uri).await?;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let has_end_session_endpoint =
            self.config.end_session_endpoint_override.is_some() || doc.end_session_endpoint.is_some();
        Ok(OidcProbeResult {
            issuer: doc.issuer,
            authorization_endpoint: doc.authorization_endpoint,
            token_endpoint: doc.token_endpoint,
            jwks_uri: doc.jwks_uri,
            has_end_session_endpoint,
            latency_ms,
        })
    }

    async fn fetch_discovery_live(&self) -> Result<OidcDiscoveryDocument, AuthError> {
        let base = self.config.issuer_url.trim().trim_end_matches('/');
        let well_known = format!("{base}/.well-known/openid-configuration");
        let resp = self
            .http
            .get(&well_known)
            .send()
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source("OIDC discovery request failed", e))?;
        let status = resp.status();
        let bytes = read_capped_body(resp, MAX_OIDC_HTTP_BODY_BYTES, "discovery").await?;
        if !status.is_success() {
            return Err(AuthError::provider_unavailable(format!("OIDC discovery HTTP {status}")));
        }
        let doc: OidcDiscoveryDocument = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::provider_unavailable_with_source("OIDC discovery JSON invalid", e))?;

        if doc.issuer.trim_end_matches('/') != base {
            return Err(AuthError::provider_unavailable(format!(
                "OIDC discovery issuer mismatch: expected {base}, got {}",
                doc.issuer
            )));
        }

        // Enforce HTTPS (unless allow_insecure_http) on ALL discovered endpoints!
        validate_oidc_url(
            &doc.authorization_endpoint,
            self.config.allow_insecure_http,
            "authorization_endpoint",
            false,
        )
        .map_err(|e| AuthError::provider_unavailable(e.to_string()))?;
        validate_oidc_url(&doc.token_endpoint, self.config.allow_insecure_http, "token_endpoint", false)
            .map_err(|e| AuthError::provider_unavailable(e.to_string()))?;
        validate_oidc_url(&doc.jwks_uri, self.config.allow_insecure_http, "jwks_uri", false)
            .map_err(|e| AuthError::provider_unavailable(e.to_string()))?;
        if let Some(end_sess) = &doc.end_session_endpoint {
            validate_oidc_url(end_sess, self.config.allow_insecure_http, "end_session_endpoint", false)
                .map_err(|e| AuthError::provider_unavailable(e.to_string()))?;
        }
        Ok(doc)
    }

    async fn fetch_jwks_live(&self, jwks_uri: &str) -> Result<Vec<Jwk>, AuthError> {
        let resp = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source("JWKS fetch failed", e))?;
        let status = resp.status();
        let bytes = read_capped_body(resp, MAX_OIDC_HTTP_BODY_BYTES, "jwks").await?;
        if !status.is_success() {
            return Err(AuthError::provider_unavailable(format!("JWKS HTTP {status}")));
        }
        parse_jwks_resilient(&bytes)
    }

    /// Fetches or returns the cached OIDC discovery document (with TTL + singleflight refresh).
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if live discovery fetch or validation fails.
    pub async fn discovery(&self) -> Result<OidcDiscoveryDocument, AuthError> {
        let now = now_unix_secs();
        let ttl = self.config.discovery_ttl_secs.max(1);
        {
            let guard = self.cache.read().await;
            if let Some(doc) = &guard.discovery
                && now.saturating_sub(guard.discovery_fetched_unix) < ttl
            {
                return Ok(doc.clone());
            }
        }

        let _refresh_guard = self.discovery_refresh_lock.lock().await;
        let now = now_unix_secs();
        {
            let guard = self.cache.read().await;
            if let Some(doc) = &guard.discovery
                && now.saturating_sub(guard.discovery_fetched_unix) < ttl
            {
                return Ok(doc.clone());
            }
        }

        let doc = self.fetch_discovery_live().await?;
        let mut guard = self.cache.write().await;
        guard.discovery = Some(doc.clone());
        guard.discovery_fetched_unix = now;
        Ok(doc)
    }

    /// Starts the Authorization Code + PKCE (`S256`) + `state` + `nonce` flow.
    ///
    /// # Errors
    /// Returns [`AuthError`] if discovery fails, the challenge cannot be persisted, or the authorization URL is invalid.
    pub async fn start_login(
        &self,
        challenges: &dyn ChallengeStore,
        redirect_to: Option<String>,
    ) -> Result<OidcStartResult, AuthError> {
        let doc = self.discovery().await?;
        let state = generate_opaque_token();
        let nonce = generate_opaque_token();
        let code_verifier = generate_opaque_token();
        let code_challenge = pkce_s256_challenge(code_verifier.expose());
        let expires_at = now_unix_secs().saturating_add(self.config.challenge_ttl_secs);

        let stored = StoredOidcState {
            provider: self.config.name.clone(),
            nonce: nonce.expose().to_owned(),
            code_verifier: code_verifier.expose().to_owned(),
            redirect_to,
        };
        let payload = serde_json::to_value(&stored)
            .map_err(|e| AuthError::storage_with_source("failed to serialize OIDC state", e))?;

        let storage_key = oidc_state_storage_key(state.expose());
        let kind = oidc_challenge_kind(&self.config.name);
        challenges.put_challenge(&storage_key, &kind, "", payload, expires_at).await?;

        let mut url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| AuthError::provider_unavailable_with_source("invalid authorization_endpoint URL", e))?;

        let mut scopes = self.config.scopes.clone();
        if !scopes.iter().any(|s| s == "openid") {
            scopes.insert(0, "openid".to_owned());
        }

        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", state.expose())
            .append_pair("nonce", nonce.expose())
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(OidcStartResult { authorization_url: url.to_string(), state, expires_at })
    }

    /// Completes the OIDC callback: atomically consumes provider-scoped hashed `state`,
    /// exchanges `code` + PKCE `code_verifier`, and strictly verifies the ID token.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidChallenge`] if `state` is missing/invalid, [`AuthError::InvalidCredentials`]
    /// if token exchange or ID token verification fails, or [`AuthError::ProviderUnavailable`] on upstream failure.
    pub async fn complete_callback(
        &self,
        challenges: &dyn ChallengeStore,
        code: &str,
        state: &str,
    ) -> Result<OidcVerifiedIdentity, AuthError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: Option<String>,
        }

        if code.trim().is_empty() || state.trim().is_empty() {
            return Err(AuthError::InvalidChallenge);
        }

        let storage_key = oidc_state_storage_key(state);
        let kind = oidc_challenge_kind(&self.config.name);
        let raw_state =
            challenges.consume_challenge_once(&storage_key, &kind).await?.ok_or(AuthError::InvalidChallenge)?;
        let stored: StoredOidcState = serde_json::from_value(raw_state).map_err(|_| AuthError::InvalidChallenge)?;
        if stored.provider != self.config.name {
            return Err(AuthError::InvalidChallenge);
        }

        let doc = self.discovery().await?;

        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("authorization_code".to_owned())),
            ("code", Zeroizing::new(code.to_owned())),
            ("redirect_uri", Zeroizing::new(self.config.redirect_uri.clone())),
            ("code_verifier", Zeroizing::new(stored.code_verifier.clone())),
        ];

        let mut req = self.http.post(&doc.token_endpoint);
        match (&self.config.client_secret, self.config.token_endpoint_auth_method) {
            (Some(secret), TokenEndpointAuthMethod::ClientSecretBasic) => {
                // RFC 6749 §2.3.1: URL-encode client_id and client_secret before Base64 Basic auth.
                let enc_id: String = url::form_urlencoded::byte_serialize(self.config.client_id.as_bytes()).collect();
                let enc_sec = Zeroizing::new(
                    url::form_urlencoded::byte_serialize(secret.expose().as_bytes()).collect::<String>(),
                );
                let creds = Zeroizing::new(format!("{enc_id}:{}", *enc_sec));
                let basic = Zeroizing::new(BASE64_STD.encode(creds.as_bytes()));
                let header_val = Zeroizing::new(format!("Basic {}", *basic));
                req = req.header(reqwest::header::AUTHORIZATION, header_val.as_str());
            }
            (Some(secret), TokenEndpointAuthMethod::ClientSecretPost) => {
                form.push(("client_id", Zeroizing::new(self.config.client_id.clone())));
                form.push(("client_secret", Zeroizing::new(secret.expose().to_owned())));
            }
            (None, _) => {
                form.push(("client_id", Zeroizing::new(self.config.client_id.clone())));
            }
        }

        let form_pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let resp = req
            .form(&form_pairs)
            .send()
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source("OIDC token exchange failed", e))?;
        drop(form_pairs);
        drop(form);
        let status = resp.status();
        let bytes = read_capped_body(resp, MAX_OIDC_HTTP_BODY_BYTES, "token_endpoint").await?;

        if !status.is_success() {
            // Map 4xx token endpoint errors (e.g. invalid_grant, invalid_code) to InvalidCredentials,
            // reserving ProviderUnavailable (503) for 5xx / transport failures.
            if status.is_client_error() {
                return Err(AuthError::InvalidCredentials);
            }
            return Err(AuthError::provider_unavailable(format!("OIDC token endpoint HTTP {status}")));
        }

        let token_resp: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::provider_unavailable_with_source("OIDC token JSON invalid", e))?;

        let id_token = token_resp.id_token.filter(|s| !s.is_empty()).ok_or(AuthError::InvalidCredentials)?;

        let claims = self.verify_id_token(&doc, &id_token, &stored.nonce).await?;
        let identity = self.extract_identity(&claims, id_token, stored.redirect_to.clone())?;
        Ok(identity)
    }

    /// Builds an RP-Initiated Logout URL using `end_session_endpoint_override` if configured,
    /// otherwise falling back to the provider's discovered `end_session_endpoint`.
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if discovery fails or the logout endpoint URL is invalid.
    pub async fn build_logout_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        let endpoint = if let Some(override_url) = &self.config.end_session_endpoint_override {
            override_url.clone()
        } else {
            let doc = self.discovery().await?;
            let Some(discovered) = doc.end_session_endpoint else {
                return Ok(None);
            };
            discovered
        };
        let mut url = Url::parse(&endpoint)
            .map_err(|e| AuthError::provider_unavailable_with_source("invalid end_session_endpoint URL", e))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("client_id", &self.config.client_id);
            if let Some(hint) = id_token_hint {
                pairs.append_pair("id_token_hint", hint);
            }
            if let Some(post) = post_logout_redirect_uri {
                pairs.append_pair("post_logout_redirect_uri", post);
            }
        }
        Ok(Some(url.to_string()))
    }

    /// Strictly validates an OIDC ID token against cached/refreshed JWKS.
    ///
    /// Security invariants:
    /// - Rejects `alg: "none"`, all symmetric `HS*` algorithms, and non-approved curves.
    /// - Permits ONLY `RS256`, `ES256` (P-256), and `EdDSA` (Ed25519).
    /// - Validates `iss` (exact string), `aud`, `azp` (mandatory on multi-`aud`), `exp`, `iat`, `nbf`, and `nonce`.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidCredentials`] if signature or claim validation fails, or
    /// [`AuthError::ProviderUnavailable`] if JWKS retrieval fails.
    pub async fn verify_id_token(
        &self,
        doc: &OidcDiscoveryDocument,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<serde_json::Map<String, Value>, AuthError> {
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();

        if expected_nonce.trim().is_empty() {
            return Err(AuthError::InvalidCredentials);
        }

        let header = decode_header(id_token).map_err(|_| AuthError::InvalidCredentials)?;
        let alg = match header.alg {
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA => header.alg,
            _ => return Err(AuthError::InvalidCredentials),
        };

        let jwk = self.resolve_jwk(&doc.jwks_uri, header.kid.as_deref(), alg).await?;
        let decoding_key = decoding_key_from_jwk(&jwk, alg)?;

        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&doc.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = self.config.clock_skew_secs;
        validation.set_required_spec_claims(&["sub", "iss", "aud", "exp", "iat"]);

        let token_data = decode::<serde_json::Map<String, Value>>(id_token, &decoding_key, &validation)
            .map_err(|_| AuthError::InvalidCredentials)?;

        // Strict string `iss` check (prevents non-string or trailing-slash confusion) and numeric `iat` check.
        let iss = token_data.claims.get("iss").and_then(Value::as_str).ok_or(AuthError::InvalidCredentials)?;
        if iss != doc.issuer {
            return Err(AuthError::InvalidCredentials);
        }
        if token_data.claims.get("iat").and_then(Value::as_i64).is_none() {
            return Err(AuthError::InvalidCredentials);
        }

        // OIDC Core §3.1.3.7 #4-5: If `aud` contains multiple audiences, `azp` MUST be present and equal `client_id`.
        if let Some(Value::Array(auds)) = token_data.claims.get("aud")
            && auds.len() > 1
        {
            let azp = token_data.claims.get("azp").and_then(Value::as_str).ok_or(AuthError::InvalidCredentials)?;
            if azp != self.config.client_id {
                return Err(AuthError::InvalidCredentials);
            }
        }

        // If `azp` is present at all, OIDC Core §3.1.3.7 #5 requires it to equal `client_id`.
        if let Some(azp_val) = token_data.claims.get("azp") {
            let azp = azp_val.as_str().ok_or(AuthError::InvalidCredentials)?;
            if azp != self.config.client_id {
                return Err(AuthError::InvalidCredentials);
            }
        }

        let nonce = token_data.claims.get("nonce").and_then(Value::as_str).ok_or(AuthError::InvalidCredentials)?;
        if !ct_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(AuthError::InvalidCredentials);
        }

        Ok(token_data.claims)
    }

    async fn resolve_jwk(&self, jwks_uri: &str, kid: Option<&str>, alg: Algorithm) -> Result<Jwk, AuthError> {
        let now = now_unix_secs();
        let ttl = self.config.jwks_ttl_secs.max(1);
        {
            let guard = self.cache.read().await;
            if let Some(keys) = &guard.jwks
                && now.saturating_sub(guard.jwks_fetched_unix) < ttl
                && let Some(key) = select_jwk(keys, kid, alg)
            {
                return Ok(key.clone());
            }
        }

        // Singleflight refresh lock eliminates cache stampede on key rotation or unknown-kid floods.
        let _refresh_guard = self.jwks_refresh_lock.lock().await;
        let now = now_unix_secs();
        {
            let guard = self.cache.read().await;
            let cache_fresh = guard.jwks.is_some() && now.saturating_sub(guard.jwks_fetched_unix) < ttl;
            if cache_fresh
                && let Some(keys) = &guard.jwks
                && let Some(key) = select_jwk(keys, kid, alg)
            {
                return Ok(key.clone());
            }
            if cache_fresh && now.saturating_sub(guard.last_jwks_attempt_unix) < self.config.jwks_refresh_cooldown_secs
            {
                return Err(AuthError::InvalidCredentials);
            }
        }

        // Record attempt timestamp BEFORE/around network fetch so repeated failures honor cooldown too.
        {
            self.cache.write().await.last_jwks_attempt_unix = now;
        }

        let keys = self.fetch_jwks_live(jwks_uri).await?;
        let selected = select_jwk(&keys, kid, alg).cloned();
        {
            let mut guard = self.cache.write().await;
            guard.jwks = Some(keys);
            guard.jwks_fetched_unix = now;
            guard.last_jwks_attempt_unix = now;
        }
        selected.ok_or(AuthError::InvalidCredentials)
    }

    fn extract_identity(
        &self,
        claims: &serde_json::Map<String, Value>,
        id_token_raw: String,
        redirect_to: Option<String>,
    ) -> Result<OidcVerifiedIdentity, AuthError> {
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(AuthError::InvalidCredentials)?
            .to_owned();

        let username = claims
            .get(&self.config.username_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&subject)
            .to_owned();

        let email_verified = claims.get("email_verified").and_then(Value::as_bool).unwrap_or(false);
        let email = if !self.config.require_email_verified || email_verified {
            claims
                .get(&self.config.email_claim)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        };

        let display_name = claims
            .get(&self.config.display_name_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut groups = BTreeSet::new();
        if let Some(g) = claims.get(&self.config.groups_claim) {
            match g {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str()
                            && !s.is_empty()
                        {
                            groups.insert(s.to_owned());
                        }
                    }
                }
                Value::String(s) if !s.is_empty() => {
                    groups.insert(s.clone());
                }
                _ => {}
            }
        }

        let mut attributes = BTreeMap::new();
        for (target_key, claim_name) in &self.config.attribute_claims {
            if let Some(val) = claims.get(claim_name) {
                match val {
                    Value::String(s) if !s.is_empty() => {
                        attributes.insert(target_key.clone(), s.clone());
                    }
                    Value::Number(n) => {
                        attributes.insert(target_key.clone(), n.to_string());
                    }
                    Value::Bool(b) => {
                        attributes.insert(target_key.clone(), b.to_string());
                    }
                    _ => {}
                }
            }
        }

        let amr = claims.get("amr").and_then(Value::as_array).map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });

        Ok(OidcVerifiedIdentity {
            provider: self.config.name.clone(),
            subject,
            username,
            email,
            display_name,
            groups,
            attributes,
            amr,
            id_token_raw: SecretString::new(id_token_raw),
            redirect_to,
        })
    }
}

/// Parses a JWKS JSON payload per-key (RFC 7517 §5), skipping unsupported/encryption keys
/// (such as `RSA-OAEP-512`, `ECDH-ES`, `X25519` emitted by Keycloak 22+, Entra ID, and Okta)
/// instead of failing the entire `JwkSet` deserialization.
fn parse_jwks_resilient(raw: &[u8]) -> Result<Vec<Jwk>, AuthError> {
    #[derive(Deserialize)]
    struct RawJwkSet {
        keys: Vec<Value>,
    }
    let parsed: RawJwkSet =
        serde_json::from_slice(raw).map_err(|e| AuthError::provider_unavailable_with_source("JWKS JSON invalid", e))?;
    let mut keys = Vec::with_capacity(parsed.keys.len());
    for key_val in parsed.keys {
        if let Ok(jwk) = serde_json::from_value::<Jwk>(key_val) {
            keys.push(jwk);
        }
    }
    Ok(keys)
}

fn jwk_matches_sig_alg(k: &Jwk, alg: Algorithm) -> bool {
    let use_ok = k.common.public_key_use.as_ref().is_none_or(|u| matches!(u, PublicKeyUse::Signature));
    let ops_ok =
        k.common.key_operations.as_ref().is_none_or(|ops| ops.iter().any(|op| matches!(op, KeyOperations::Verify)));
    let alg_ok = k.common.key_algorithm.is_none_or(|ka| {
        matches!(
            (ka, alg),
            (KeyAlgorithm::RS256, Algorithm::RS256)
                | (KeyAlgorithm::ES256, Algorithm::ES256)
                | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
        )
    });
    let params_ok = match (&k.algorithm, alg) {
        (AlgorithmParameters::RSA(_), Algorithm::RS256) => true,
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => ec.curve == EllipticCurve::P256,
        (AlgorithmParameters::OctetKeyPair(okp), Algorithm::EdDSA) => okp.curve == EllipticCurve::Ed25519,
        _ => false,
    };
    use_ok && ops_ok && alg_ok && params_ok
}

fn select_jwk<'a>(keys: &'a [Jwk], kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    if let Some(kid) = kid {
        let mut matches =
            keys.iter().filter(|k| k.common.key_id.as_deref() == Some(kid) && jwk_matches_sig_alg(k, alg));
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        return Some(first);
    }
    // When JWT omits `kid`, require a SINGLE unambiguous matching signing key.
    let mut matches = keys.iter().filter(|k| jwk_matches_sig_alg(k, alg));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

fn decoding_key_from_jwk(jwk: &Jwk, alg: Algorithm) -> Result<DecodingKey, AuthError> {
    if !jwk_matches_sig_alg(jwk, alg) {
        return Err(AuthError::InvalidCredentials);
    }
    DecodingKey::from_jwk(jwk).map_err(|_| AuthError::InvalidCredentials)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_by_default_and_forbids_issuer_query() {
        let http_cfg =
            OidcProviderConfig::new("corp", "http://127.0.0.1:8080", "client", "https://app.example.com/callback");
        assert!(OidcProvider::new(http_cfg).is_err());

        let query_cfg = OidcProviderConfig::new(
            "corp",
            "https://idp.example.com?foo=bar",
            "client",
            "https://app.example.com/callback",
        );
        assert!(OidcProvider::new(query_cfg).is_err());

        let js_cfg = OidcProviderConfig::new("corp", "https://idp.example.com", "client", "javascript:alert(1)");
        assert!(OidcProvider::new(js_cfg).is_err());

        let mut dev_cfg =
            OidcProviderConfig::new("corp", "http://127.0.0.1:8080", "client", "http://127.0.0.1:3000/callback");
        dev_cfg.allow_insecure_http = true;
        assert!(OidcProvider::new(dev_cfg).is_ok());
    }

    #[test]
    fn resilient_jwks_skips_keycloak_encryption_keys_and_enforces_single_nokid_key() {
        let jwks_json = serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "enc-1",
                    "use": "enc",
                    "alg": "RSA-OAEP-512",
                    "n": "AQAB",
                    "e": "AQAB"
                },
                {
                    "kty": "OKP",
                    "crv": "X25519",
                    "kid": "x25519-enc",
                    "use": "enc",
                    "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": "ed-sig-1",
                    "use": "sig",
                    "alg": "EdDSA",
                    "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            ]
        });
        let keys = parse_jwks_resilient(jwks_json.to_string().as_bytes()).unwrap();
        let selected = select_jwk(&keys, Some("ed-sig-1"), Algorithm::EdDSA).expect("valid Ed25519 sig key must parse");
        assert_eq!(selected.common.key_id.as_deref(), Some("ed-sig-1"));
        assert!(select_jwk(&keys, None, Algorithm::EdDSA).is_some());
    }

    #[test]
    fn extract_identity_parses_amr_and_asserts_strong_mfa_fail_closed() {
        let mut cfg =
            OidcProviderConfig::new("corp", "https://idp.example.com", "client", "https://app.example.com/callback");
        cfg.require_email_verified = false;
        let provider = OidcProvider::new(cfg).unwrap();

        let extract = |claims: Value| {
            let map = claims.as_object().cloned().unwrap();
            provider.extract_identity(&map, "raw-id-token".into(), None).unwrap()
        };

        // Strong MFA indicators (including mixed case / whitespace normalization).
        let id_mfa = extract(serde_json::json!({"sub": "u1", "amr": ["pwd", "mfa"]}));
        assert_eq!(id_mfa.amr, vec!["pwd", "mfa"]);
        assert!(id_mfa.asserts_strong_mfa());

        let id_hwk = extract(serde_json::json!({"sub": "u1", "amr": ["hwk"]}));
        assert_eq!(id_hwk.amr, vec!["hwk"]);
        assert!(id_hwk.asserts_strong_mfa());

        let id_otp = extract(serde_json::json!({"sub": "u1", "amr": ["otp"]}));
        assert_eq!(id_otp.amr, vec!["otp"]);
        assert!(id_otp.asserts_strong_mfa());

        for indicator in ["OTP", "  TOTP ", "fido", "MFA", "HwK"] {
            let id = extract(serde_json::json!({"sub": "u1", "amr": [indicator]}));
            assert!(id.asserts_strong_mfa(), "indicator {indicator:?} must assert strong MFA");
        }

        // Weak / single-factor methods (`pwd`, `sms`, `tel`, `kba`, `swk`, blank) -> fail closed.
        let id_pwd = extract(serde_json::json!({"sub": "u1", "amr": ["pwd"]}));
        assert_eq!(id_pwd.amr, vec!["pwd"]);
        assert!(!id_pwd.asserts_strong_mfa());

        for weak in ["sms", "tel", "kba", "swk", "SWK", "", "   "] {
            let id = extract(serde_json::json!({"sub": "u1", "amr": [weak]}));
            assert!(!id.asserts_strong_mfa(), "weak/single-factor indicator {weak:?} must NOT assert strong MFA");
        }

        // Absent `amr` -> empty and fail closed.
        let id_absent = extract(serde_json::json!({"sub": "u1"}));
        assert_eq!(id_absent.amr, Vec::<String>::new());
        assert!(!id_absent.asserts_strong_mfa());

        // Non-array `amr` -> empty and fail closed.
        for bad in
            [serde_json::json!("mfa"), serde_json::json!(42), serde_json::json!(null), serde_json::json!({"a": "mfa"})]
        {
            let id_bad = extract(serde_json::json!({"sub": "u1", "amr": bad}));
            assert_eq!(id_bad.amr, Vec::<String>::new());
            assert!(!id_bad.asserts_strong_mfa());
        }

        // Malformed non-string & blank entries gracefully filtered.
        let id_mixed_weak =
            extract(serde_json::json!({"sub": "u1", "amr": [123, null, true, {"k": "v"}, "   ", "pwd"]}));
        assert_eq!(id_mixed_weak.amr, vec!["pwd"]);
        assert!(!id_mixed_weak.asserts_strong_mfa());

        let id_mixed_strong = extract(serde_json::json!({"sub": "u1", "amr": [123, null, false, "  hwk  "]}));
        assert_eq!(id_mixed_strong.amr, vec!["hwk"]);
        assert!(id_mixed_strong.asserts_strong_mfa());
    }
}
