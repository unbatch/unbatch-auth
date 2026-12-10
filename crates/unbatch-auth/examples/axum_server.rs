//! Minimal self-contained Axum 0.8 HTTP server demonstrating `unbatch-auth`
//! with local Argon2id login, cookie sessions, CSRF protection, `PeerAddr`
//! client IP extraction, and CEF audit logging.
//!
//! Run with:
//! ```sh
//! cargo run -p unbatch-auth --example axum_server --no-default-features --features "local,cef,axum"
//! ```
//!
//! Try it with `curl` (demo credentials: `alice` / `DemoPass!2026`):
//! ```sh
//! # 1. Inspect active providers
//! curl -s http://127.0.0.1:3000/auth/providers | jq .
//!
//! # 2. Log in (saves the HttpOnly session cookie to cookies.txt)
//! curl -i -c cookies.txt -X POST http://127.0.0.1:3000/auth/login \
//!   -H 'Content-Type: application/json' \
//!   -H 'Origin: http://localhost:3000' \
//!   -H 'X-Requested-With: fetch' \
//!   -d '{"username":"alice","password":"DemoPass!2026"}'
//!
//! # 3. Fetch the authenticated Principal (/auth/me and custom /api/whoami)
//! curl -s -b cookies.txt http://127.0.0.1:3000/auth/me | jq .
//! curl -s -b cookies.txt http://127.0.0.1:3000/api/whoami | jq .
//!
//! # 4. Log out and clear the session cookie
//! curl -i -b cookies.txt -c cookies.txt -X POST http://127.0.0.1:3000/auth/logout \
//!   -H 'Origin: http://localhost:3000' \
//!   -H 'X-Requested-With: fetch'
//! ```

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::routing::get;
use axum::{Json, Router};
use unbatch_auth::audit::cef::CefFormatter;
use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::http_axum::{AuthHttpConfig, AuthHttpState, AuthPrincipal, ClientIpSource, mount_auth_routes};
use unbatch_auth::providers::local::hash_password;
use unbatch_auth::{
    AuditEvent, AuditSink, AuthConfig, AuthError, AuthService, ChallengeStore, MemoryAuthStore, Principal,
    SecretString, SessionConfig, SessionStore, UserRecord, UserStore,
};

/// Minimal audit sink that prints CEF:0 lines to stderr.
struct StderrCefAuditSink {
    formatter: CefFormatter,
}

#[async_trait]
impl AuditSink for StderrCefAuditSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        eprintln!("{}", self.formatter.format_cef(&event));
        Ok(())
    }
}

async fn whoami(AuthPrincipal(principal): AuthPrincipal) -> Json<Principal> {
    Json(principal)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Explicit localhost HTTP development config (`cookie_secure = false` ONLY for local HTTP).
    let auth_cfg = AuthConfig::default().with_session(SessionConfig::default().with_cookie_secure(false));

    let store = Arc::new(MemoryAuthStore::new());
    let audit: Arc<dyn AuditSink> =
        Arc::new(StderrCefAuditSink { formatter: CefFormatter::new("axum-demo", env!("CARGO_PKG_VERSION")) });

    let service = Arc::new(AuthService::try_new(
        auth_cfg,
        Arc::clone(&store) as Arc<dyn UserStore>,
        Arc::clone(&store) as Arc<dyn SessionStore>,
        Arc::clone(&store) as Arc<dyn ChallengeStore>,
        audit,
    )?);

    // Seed a demo user account (`alice` / `DemoPass!2026`).
    let mut alice = UserRecord::new("u-demo-1", "alice", now_unix_secs());
    alice.display_name = Some("Alice Demo".to_owned());
    alice.password_hash = Some(hash_password(SecretString::new("DemoPass!2026")).await?);
    alice.roles.insert("analyst".to_owned());
    store.create_user(alice).await?;

    let http_cfg = AuthHttpConfig::new()
        .with_allowed_origins(["http://localhost:3000", "http://127.0.0.1:3000"])
        .with_client_ip_source(ClientIpSource::PeerAddr);
    let state = AuthHttpState::new(service, http_cfg);

    let app = mount_auth_routes(Router::new(), "/auth").route("/api/whoami", get(whoami)).with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("Listening on http://{addr} (demo user: alice / DemoPass!2026)");

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
