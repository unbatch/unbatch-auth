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

#[cfg(feature = "saml")]
pub mod saml;

#[cfg(feature = "webauthn")]
pub mod webauthn;

#[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
use std::collections::BTreeSet;
#[cfg(any(feature = "oidc", feature = "ldap"))]
use std::sync::Arc;

#[cfg(any(feature = "oidc", feature = "ldap"))]
use async_trait::async_trait;

#[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
use crate::error::AuthError;

/// Normalizes and validates an external identity provider slug (`1..=64` ASCII lowercase
/// alphanumeric characters, `-`, or `_`, starting with an ASCII alphanumeric character).
///
/// Rejects the reserved slug `"local"` so dynamic external providers cannot collide with
/// built-in local password authentication.
///
/// # Errors
/// Returns [`AuthError::Config`] if the slug is empty, too long, reserved, or contains
/// disallowed characters.
#[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
pub fn normalize_provider_slug(raw: &str) -> Result<String, AuthError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 64 {
        return Err(AuthError::config("provider slug must be 1..=64 characters"));
    }
    if slug == "local" {
        return Err(AuthError::config("provider slug 'local' is reserved"));
    }
    let first_ok = slug.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric());
    let all_ok = slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !first_ok || !all_ok {
        return Err(AuthError::config(
            "provider slug must start with an ASCII letter or digit and contain only a-z, 0-9, '-', '_'",
        ));
    }
    Ok(slug)
}

/// Evaluates `(group_name, role)` mapping rules case-insensitively against a user's `groups`,
/// returning the highest-ordered matching role (`Ord::max`) or `default_role` when no rule matches.
#[cfg(any(feature = "oidc", feature = "ldap", feature = "saml"))]
#[must_use]
pub fn resolve_highest_mapped_role<R: Ord + Copy>(
    groups: &BTreeSet<String>,
    rules: &[(&str, R)],
    default_role: R,
) -> R {
    let mut best: Option<R> = None;
    for &(group_pattern, role) in rules {
        let needle = group_pattern.trim();
        if needle.is_empty() {
            continue;
        }
        if groups.iter().any(|g| g.eq_ignore_ascii_case(needle)) {
            best = Some(match best {
                Some(cur) => cur.max(role),
                None => role,
            });
        }
    }
    best.unwrap_or(default_role)
}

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

#[cfg(all(test, any(feature = "oidc", feature = "ldap")))]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn normalize_provider_slug_validates_format_and_reserved_name() {
        assert_eq!(normalize_provider_slug("  Corp-SSO_1 ").unwrap(), "corp-sso_1");
        assert_eq!(normalize_provider_slug("0ad").unwrap(), "0ad");
        assert!(normalize_provider_slug("local").is_err());
        assert!(normalize_provider_slug("LOCAL").is_err());
        assert!(normalize_provider_slug("").is_err());
        assert!(normalize_provider_slug("-leading-dash").is_err());
        assert!(normalize_provider_slug("_leading-underscore").is_err());
        assert!(normalize_provider_slug("bad/slug").is_err());
        assert!(normalize_provider_slug(&"a".repeat(65)).is_err());
    }

    #[test]
    fn resolve_highest_mapped_role_picks_highest_case_insensitively() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        enum Role {
            Viewer = 1,
            Editor = 2,
            Admin = 3,
        }

        let groups: BTreeSet<String> = ["App_Viewers".into(), "App_Editors".into()].into();
        let rules = [("app_admins", Role::Admin), ("app_editors", Role::Editor), ("app_viewers", Role::Viewer)];
        assert_eq!(resolve_highest_mapped_role(&groups, &rules, Role::Viewer), Role::Editor);

        let mut with_admin = groups;
        with_admin.insert("APP_ADMINS".into());
        assert_eq!(resolve_highest_mapped_role(&with_admin, &rules, Role::Viewer), Role::Admin);

        let empty = BTreeSet::new();
        assert_eq!(resolve_highest_mapped_role(&empty, &rules, Role::Viewer), Role::Viewer);
    }
}
