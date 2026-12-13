#[cfg(any(feature = "oidc", feature = "kz"))]
use std::time::Duration;

use crate::error::AuthError;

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

/// Builds a `rustls::ClientConfig` with `WebPKI` root certificates plus optional custom CAs.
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

    // Using rustls's `ring` provider intentionally avoids `aws-lc-rs`'s CMake/C++ build
    // toolchain requirements on Windows/air-gapped hosts.
    #[expect(deprecated, reason = "ring avoids aws-lc-rs CMake/C++ build dependencies on Windows and air-gapped hosts")]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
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
