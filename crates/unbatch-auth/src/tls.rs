//! TLS helpers: post-quantum (`X25519MLKEM768`) `rustls` crypto provider configuration,
//! environment toggle parsing, custom CA PEM loading (`SSL_CERT_FILE` + inline PEM), and
//! hardened outbound `reqwest`/`rustls` builders.

#[cfg(any(feature = "oidc", feature = "kz"))]
use std::time::Duration;

#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "oidc", feature = "kz"))]
use crate::error::AuthError;

/// Parses a boolean post-quantum TLS key-exchange toggle (`true` by default;
/// `"0"`, `"false"`, `"no"`, `"off"`, case-insensitive and trimmed, disable PQC).
///
/// Intended as a product-agnostic escape hatch for deployments behind legacy corporate
/// MITM proxies or old TLS middleboxes that reject larger hybrid PQ `ClientHello` packets.
#[must_use]
pub fn parse_tls_pqc_flag(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"),
        None => true,
    }
}

/// Reads a post-quantum TLS toggle from the given environment variable name via
/// [`parse_tls_pqc_flag`] (returns `true` when unset or empty).
#[must_use]
pub fn tls_pqc_enabled_from_env(env_var: &str) -> bool {
    parse_tls_pqc_flag(std::env::var(env_var).ok().as_deref())
}

/// Returns `true` if `group` is a post-quantum or hybrid post-quantum TLS key-exchange group.
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
#[must_use]
pub fn is_pq_kx_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::X25519MLKEM768
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::MLKEM512
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
    )
}

/// Builds a [`rustls::crypto::CryptoProvider`] honoring the `pqc` toggle.
///
/// - With feature `tls-aws-lc-rs` enabled: uses `aws-lc-rs`. When `pqc` is `true`,
///   hybrid post-quantum `X25519MLKEM768` is preferred first for TLS 1.3 key exchange.
///   When `pqc` is `false`, post-quantum key-exchange groups are stripped while classical
///   ECDHE groups (`X25519`, `secp256r1`, `secp384r1`) remain available.
/// - Without `tls-aws-lc-rs`: uses `ring` (TLS default, classical ECDHE only; note that the
///   separate `oidc` feature compiles `aws-lc-rs` via `jsonwebtoken 10.4`).
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
#[must_use]
pub fn build_rustls_provider(pqc: bool) -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "tls-aws-lc-rs")]
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "tls-aws-lc-rs"))]
    let mut provider = {
        // Using rustls's `ring` provider as the TLS default avoids pulling `aws-lc-rs` into
        // `aws-lc-sys`-free builds (when `oidc` and `tls-aws-lc-rs` are both disabled).
        #[expect(
            deprecated,
            reason = "ring TLS default avoids aws-lc-rs in builds without tls-aws-lc-rs (and without oidc)"
        )]
        rustls::crypto::ring::default_provider()
    };
    if !pqc {
        provider.kx_groups.retain(|g| !is_pq_kx_group(g.name()));
    }
    provider
}

/// Installs [`build_rustls_provider`]`(pqc)` as the process-global default
/// [`rustls::crypto::CryptoProvider`] if none is installed yet.
///
/// Returns `true` if this call installed the default provider, or `false` if a process-global
/// provider was already installed. Safe to call multiple times across threads.
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
#[expect(
    clippy::must_use_candidate,
    reason = "installs process-global CryptoProvider as a side effect; callers may ignore the return value"
)]
pub fn install_default_rustls_provider(pqc: bool) -> bool {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return false;
    }
    build_rustls_provider(pqc).install_default().is_ok()
}

/// Reads the post-quantum TLS toggle from `env_var` via [`tls_pqc_enabled_from_env`] and
/// installs the resulting process-global [`rustls::crypto::CryptoProvider`] if none is set yet.
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
#[expect(
    clippy::must_use_candidate,
    reason = "installs process-global CryptoProvider as a side effect; callers may ignore the return value"
)]
pub fn install_default_rustls_provider_from_env(env_var: &str) -> bool {
    install_default_rustls_provider(tls_pqc_enabled_from_env(env_var))
}

/// Collects individual PEM CA sources (`extra_ca_pem` and/or `SSL_CERT_FILE`) separately so each
/// configured source is independently validated (a valid `SSL_CERT_FILE` must never mask a corrupt
/// inline `extra_ca_pem`).
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "oidc", feature = "kz"))]
fn collect_ca_pem_sources(extra_ca_pem: Option<&str>) -> Result<Vec<(&'static str, Vec<u8>)>, AuthError> {
    let mut sources = Vec::new();
    if let Some(pem) = extra_ca_pem
        && !pem.trim().is_empty()
    {
        sources.push(("inline extra_ca_pem", pem.as_bytes().to_vec()));
    }
    if let Ok(raw_path) = std::env::var("SSL_CERT_FILE") {
        let path = raw_path.trim();
        if !path.is_empty() {
            let bytes = std::fs::read(path)
                .map_err(|e| AuthError::config_with_source(format!("failed to read SSL_CERT_FILE ({path})"), e))?;
            if bytes.iter().all(u8::is_ascii_whitespace) {
                return Err(AuthError::config(format!("SSL_CERT_FILE ({path}) is empty")));
            }
            sources.push(("SSL_CERT_FILE", bytes));
        }
    }
    Ok(sources)
}

/// Returns the fallback `rustls::crypto::CryptoProvider` used when the host application
/// has not installed a process-global default via `CryptoProvider::install_default`.
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
fn fallback_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(build_rustls_provider(true))
}

/// Resolves the `CryptoProvider` to use, preferring an already-installed process-global default.
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
fn resolve_crypto_provider_with(
    installed: Option<&std::sync::Arc<rustls::crypto::CryptoProvider>>,
) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    installed.map_or_else(fallback_crypto_provider, std::sync::Arc::clone)
}

/// Builds a `rustls::ClientConfig` with `WebPKI` root certificates plus optional custom CAs.
///
/// If the host application has already installed a process-global
/// [`rustls::crypto::CryptoProvider`] (for example, `aws-lc-rs` with `X25519MLKEM768`),
/// it is respected automatically; otherwise falls back to `aws-lc-rs` (with feature
/// `tls-aws-lc-rs`) or `ring` (the default `rustls` TLS provider).
#[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
pub(crate) fn build_rustls_client_config(extra_ca_pem: Option<&str>) -> Result<rustls::ClientConfig, AuthError> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    for (label, pem_bytes) in collect_ca_pem_sources(extra_ca_pem)? {
        let mut ders = Vec::new();
        for cert in CertificateDer::pem_slice_iter(&pem_bytes) {
            let der =
                cert.map_err(|e| AuthError::config_with_source(format!("invalid PEM CA certificate in {label}"), e))?;
            ders.push(der);
        }
        let (added, ignored) = root_store.add_parsable_certificates(ders);
        if added == 0 {
            return Err(AuthError::config(format!("{label} yielded 0 usable certificates (ignored={ignored})")));
        }
        if ignored > 0 {
            tracing::warn!(source = label, added, ignored, "ignored unparsable certificates in custom CA PEM bundle");
        }
    }

    let provider = resolve_crypto_provider_with(rustls::crypto::CryptoProvider::get_default());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AuthError::config_with_source("failed to configure TLS versions", e))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(config)
}

/// Builds a `reqwest::Client` with optional custom CA bundle (inline PEM and/or `SSL_CERT_FILE`),
/// explicit `redirect::Policy::none()` (prevents leaking `client_secret`/`code`/tokens across redirects),
/// and bounded connect timeout.
#[cfg(any(feature = "oidc", feature = "kz"))]
pub(crate) fn build_reqwest_client(
    extra_ca_pem: Option<&str>,
    timeout: Duration,
) -> Result<reqwest::Client, AuthError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .redirect(reqwest::redirect::Policy::none());
    for (label, pem_bytes) in collect_ca_pem_sources(extra_ca_pem)? {
        let certs = reqwest::Certificate::from_pem_bundle(&pem_bytes)
            .map_err(|e| AuthError::config_with_source(format!("invalid custom CA PEM bundle in {label}"), e))?;
        if certs.is_empty() {
            return Err(AuthError::config(format!("{label} yielded 0 certificates")));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().map_err(|e| AuthError::config_with_source("failed to build HTTP client", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tls_pqc_flag_defaults_true_and_honors_disable_values() {
        assert!(parse_tls_pqc_flag(None));
        assert!(parse_tls_pqc_flag(Some("")));
        assert!(parse_tls_pqc_flag(Some("   ")));
        assert!(parse_tls_pqc_flag(Some("true")));
        assert!(parse_tls_pqc_flag(Some("TRUE")));
        assert!(parse_tls_pqc_flag(Some("1")));
        assert!(parse_tls_pqc_flag(Some("yes")));
        assert!(parse_tls_pqc_flag(Some("on")));
        assert!(!parse_tls_pqc_flag(Some("false")));
        assert!(!parse_tls_pqc_flag(Some("FALSE")));
        assert!(!parse_tls_pqc_flag(Some("0")));
        assert!(!parse_tls_pqc_flag(Some(" 0 ")));
        assert!(!parse_tls_pqc_flag(Some("no")));
        assert!(!parse_tls_pqc_flag(Some("NO")));
        assert!(!parse_tls_pqc_flag(Some("off")));
        assert!(!parse_tls_pqc_flag(Some("  Off  ")));
    }

    #[test]
    fn tls_pqc_enabled_from_env_defaults_true_when_unset() {
        assert!(tls_pqc_enabled_from_env("UNBATCH_AUTH_TEST_UNSET_TLS_PQC_VAR_9F3A"));
    }

    #[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
    #[test]
    fn build_rustls_provider_honors_pqc_toggle() {
        let pq_provider = build_rustls_provider(true);
        let pq_names: Vec<rustls::NamedGroup> = pq_provider.kx_groups.iter().map(|g| g.name()).collect();
        #[cfg(feature = "tls-aws-lc-rs")]
        assert_eq!(pq_names.first().copied(), Some(rustls::NamedGroup::X25519MLKEM768));
        #[cfg(not(feature = "tls-aws-lc-rs"))]
        assert!(!pq_names.iter().any(|&g| is_pq_kx_group(g)));
        assert!(pq_names.contains(&rustls::NamedGroup::X25519));
        assert!(pq_names.contains(&rustls::NamedGroup::secp256r1));
        assert!(pq_names.contains(&rustls::NamedGroup::secp384r1));

        let classical_provider = build_rustls_provider(false);
        let classical_names: Vec<rustls::NamedGroup> = classical_provider.kx_groups.iter().map(|g| g.name()).collect();
        assert!(!classical_names.iter().any(|&g| is_pq_kx_group(g)));
        assert!(!classical_names.contains(&rustls::NamedGroup::X25519MLKEM768));
        assert!(classical_names.contains(&rustls::NamedGroup::X25519));
        assert!(classical_names.contains(&rustls::NamedGroup::secp256r1));
        assert!(classical_names.contains(&rustls::NamedGroup::secp384r1));
    }

    #[cfg(any(feature = "ldap", feature = "cef", feature = "postgres", feature = "redis", feature = "tls-aws-lc-rs"))]
    #[test]
    fn install_default_rustls_provider_is_idempotent() {
        let _ = install_default_rustls_provider(true);
        assert!(!install_default_rustls_provider(true));
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
    #[test]
    fn resolve_provider_prefers_installed_global_provider() {
        use std::sync::Arc;

        let custom = fallback_crypto_provider();
        let chosen = resolve_crypto_provider_with(Some(&custom));
        assert!(Arc::ptr_eq(&custom, &chosen));
    }

    #[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
    #[test]
    fn fallback_provider_matches_enabled_feature() {
        let provider = resolve_crypto_provider_with(None);
        let names: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        #[cfg(feature = "tls-aws-lc-rs")]
        assert_eq!(names.first().copied(), Some(rustls::NamedGroup::X25519MLKEM768));
        #[cfg(not(feature = "tls-aws-lc-rs"))]
        {
            assert!(!names.contains(&rustls::NamedGroup::X25519MLKEM768));
            assert!(names.contains(&rustls::NamedGroup::X25519));
        }
    }

    #[cfg(any(feature = "ldap", feature = "cef", feature = "postgres"))]
    #[expect(clippy::expect_used, reason = "unit test assertions")]
    #[test]
    fn build_rustls_client_config_respects_process_default_provider() {
        use std::sync::Arc;

        let _ = install_default_rustls_provider(true);
        let installed = rustls::crypto::CryptoProvider::get_default().expect("default provider installed");
        let cfg = build_rustls_client_config(None).expect("build rustls client config");
        assert!(Arc::ptr_eq(cfg.crypto_provider(), installed));
    }
}
