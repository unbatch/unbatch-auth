#[cfg(feature = "local")]
pub mod local;

#[cfg(feature = "totp")]
pub mod totp;

#[cfg(feature = "oidc")]
pub mod oidc;

#[cfg(feature = "ldap")]
pub mod ldap;

#[cfg(feature = "kz")]
pub mod kz;

#[cfg(any(feature = "oidc", feature = "ldap"))]
use std::sync::Arc;

#[cfg(any(feature = "oidc", feature = "ldap"))]
use async_trait::async_trait;

#[cfg(any(feature = "oidc", feature = "ldap"))]
use crate::error::AuthError;

/// Dynamic runtime resolver for OIDC providers (e.g. loaded from PostgreSQL with encrypted secrets
/// and warm JWKS/discovery caches so `IdPs` can be added, updated, or disabled without restarting).
#[cfg(feature = "oidc")]
#[async_trait]
pub trait OidcProviderResolver: Send + Sync {
    /// Resolves an enabled OIDC provider by logical `name` / slug, returning `Ok(None)` if not found or disabled.
    async fn resolve_oidc_provider(&self, name: &str) -> Result<Option<Arc<oidc::OidcProvider>>, AuthError>;

    /// Lists logical names/slugs of all currently enabled OIDC providers (in display/priority order).
    async fn list_oidc_provider_names(&self) -> Result<Vec<String>, AuthError>;
}

/// Dynamic runtime resolver for LDAP / Active Directory providers (supports multiple directories
/// ordered by priority and updated at runtime without restarting).
#[cfg(feature = "ldap")]
#[async_trait]
pub trait LdapProviderResolver: Send + Sync {
    /// Resolves an enabled LDAP provider by logical `name` / slug, returning `Ok(None)` if not found or disabled.
    async fn resolve_ldap_provider(&self, name: &str) -> Result<Option<Arc<ldap::LdapProvider>>, AuthError>;

    /// Lists all currently enabled LDAP providers as `(name, provider)` pairs in priority order.
    async fn list_ldap_providers(&self) -> Result<Vec<(String, Arc<ldap::LdapProvider>)>, AuthError>;
}
