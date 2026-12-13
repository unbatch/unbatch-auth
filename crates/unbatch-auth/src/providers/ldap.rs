use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};

use crate::error::AuthError;
use crate::principal::SecretString;
use crate::tls::build_rustls_client_config;

/// Active Directory `userAccountControl` ACCOUNTDISABLE flag (bit 1 = 0x0002).
pub const AD_UAC_ACCOUNT_DISABLE: u64 = 0x0002;
/// Active Directory `LDAP_MATCHING_RULE_IN_CHAIN` OID for recursive nested group membership.
pub const AD_NESTED_MEMBER_OF_OID: &str = "1.2.840.113556.1.4.1941";
const LDAP_PAGE_SIZE: i32 = 500;

/// LDAP / Active Directory / `FreeIPA` / ALD Pro provider configuration.
#[non_exhaustive]
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public LDAP provider configuration exposes independent boolean feature flags"
)]
pub struct LdapConfig {
    /// Logical provider name/slug used when registering multiple LDAP directories (default `"ldap"`).
    pub name: String,
    /// Directory server URL (`ldaps://ad.corp.local:636` or `ldap://ad.corp.local:389` with `use_starttls = true`).
    pub url: String,
    /// Use `StartTLS` when connecting via `ldap://` (ignored for `ldaps://`).
    pub use_starttls: bool,
    /// Plaintext LDAP is FORBIDDEN by default; set `true` ONLY for isolated local dev/testing.
    pub allow_insecure_plaintext: bool,
    /// Optional inline PEM CA certificates (combined with `SSL_CERT_FILE`).
    pub extra_ca_pem: Option<String>,
    /// Connection timeout in seconds (default 10s).
    pub connect_timeout_secs: u64,
    /// Per-operation LDAP timeout in seconds (applied to every bind/search/unbind, default 10s).
    pub op_timeout_secs: u64,
    /// Service account DN for initial user lookup bind.
    pub bind_dn: String,
    /// Service account password.
    pub bind_password: SecretString,
    /// Base DN for user search (e.g. `ou=Users,dc=corp,dc=local`).
    pub user_base_dn: String,
    /// LDAP filter template containing `{username}` placeholder.
    /// Default for AD: `(&(objectClass=user)(sAMAccountName={username}))`.
    /// Example for FreeIPA/OpenLDAP: `(uid={username})`.
    pub user_filter: String,
    /// Base DN for group search (defaults to `user_base_dn` when `None`).
    /// When set, `memberOf` entries outside this suffix are ignored to prevent cross-OU bare-CN spoofing.
    pub group_base_dn: Option<String>,
    /// Store full lowercase/trimmed group DNs instead of bare CNs in `Principal::groups` (default `false`).
    pub use_full_group_dns: bool,
    /// Optional explicit immutable subject attribute name (e.g. `"objectGUID"`, `"entryUUID"`, `"ipaUniqueID"`).
    /// When `None`, auto-detects `objectGUID` (binary UUID) -> `entryUUID` -> `ipaUniqueID` -> normalized lowercase DN.
    pub subject_attribute: Option<String>,
    /// Attribute holding user display name (default `"displayName"`).
    pub display_name_attribute: String,
    /// Attribute holding email address (default `"mail"`).
    pub email_attribute: String,
    /// Attribute holding direct group DNs (default `"memberOf"`).
    pub group_member_attribute: String,
    /// Enable Active Directory recursive nested group resolution via `1.2.840.113556.1.4.1941` with `SimplePagedResults`.
    pub nested_groups: bool,
    /// Check Active Directory `userAccountControl & 2 == 0` disabled flag (default `true`).
    pub check_ad_uac_disabled: bool,
    /// Optional case-insensitive whitelist of allowed group names (CN or full DN).
    pub allowed_groups: BTreeSet<String>,
    /// Generic mapping from target `Principal.attributes` key -> LDAP attribute name.
    pub attribute_map: BTreeMap<String, String>,
    /// Allow just-in-time provisioning of new `UserRecord` rows on first LDAP login (default `true`).
    /// Set `false` to restrict login strictly to pre-provisioned accounts.
    pub allow_jit_provisioning: bool,
}

impl fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConfig")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("use_starttls", &self.use_starttls)
            .field("allow_insecure_plaintext", &self.allow_insecure_plaintext)
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"[REDACTED]")
            .field("user_base_dn", &self.user_base_dn)
            .field("user_filter", &self.user_filter)
            .field("group_base_dn", &self.group_base_dn)
            .field("use_full_group_dns", &self.use_full_group_dns)
            .field("subject_attribute", &self.subject_attribute)
            .field("nested_groups", &self.nested_groups)
            .field("allowed_groups", &self.allowed_groups)
            .field("attribute_map", &self.attribute_map)
            .finish_non_exhaustive()
    }
}

impl LdapConfig {
    #[must_use]
    pub fn active_directory(
        url: impl Into<String>,
        bind_dn: impl Into<String>,
        bind_password: SecretString,
        user_base_dn: impl Into<String>,
    ) -> Self {
        Self {
            name: "ldap".into(),
            url: url.into(),
            use_starttls: false,
            allow_insecure_plaintext: false,
            extra_ca_pem: None,
            connect_timeout_secs: 10,
            op_timeout_secs: 10,
            bind_dn: bind_dn.into(),
            bind_password,
            user_base_dn: user_base_dn.into(),
            user_filter: "(&(objectClass=user)(sAMAccountName={username}))".into(),
            group_base_dn: None,
            use_full_group_dns: false,
            subject_attribute: None,
            display_name_attribute: "displayName".into(),
            email_attribute: "mail".into(),
            group_member_attribute: "memberOf".into(),
            nested_groups: true,
            check_ad_uac_disabled: true,
            allowed_groups: BTreeSet::new(),
            attribute_map: BTreeMap::new(),
            allow_jit_provisioning: true,
        }
    }

    /// Sets the logical provider name/slug (used when configuring multiple LDAP directories).
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Configures whether first-time LDAP logins may auto-provision a new `UserRecord` (default `true`).
    #[must_use]
    pub fn with_allow_jit_provisioning(mut self, allow: bool) -> Self {
        self.allow_jit_provisioning = allow;
        self
    }

    /// Validates transport security and URL syntax before establishing a connection.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if the provider name, URL, TLS policy, or filter template is invalid.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.name.is_empty() || self.name != self.name.trim() || self.name.chars().any(char::is_control) {
            return Err(AuthError::config(
                "LDAP provider name cannot be empty, contain control characters, or have leading/trailing whitespace",
            ));
        }
        if self.name.eq_ignore_ascii_case("local") {
            return Err(AuthError::config("LDAP provider name 'local' is reserved"));
        }
        let trimmed = self.url.trim();
        let lower = trimmed.to_ascii_lowercase();
        let is_ldaps = lower.starts_with("ldaps://");
        let is_ldap = lower.starts_with("ldap://");
        if !is_ldaps && !is_ldap {
            return Err(AuthError::config(format!("LDAP url must start with ldaps:// or ldap://, got: {}", self.url)));
        }
        let authority = if is_ldaps { &trimmed[8..] } else { &trimmed[7..] };
        let host_port = authority.split('/').next().unwrap_or("");
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            let Some((ipv6, after)) = rest.split_once(']') else {
                return Err(AuthError::config(format!("LDAP url has unclosed IPv6 host bracket: {}", self.url)));
            };
            if !after.is_empty() && !after.starts_with(':') {
                return Err(AuthError::config(format!("LDAP url has invalid IPv6 host/port: {}", self.url)));
            }
            ipv6
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err(AuthError::config(format!("LDAP url missing host: {}", self.url)));
        }
        if is_ldap && !self.use_starttls && !self.allow_insecure_plaintext {
            return Err(AuthError::config(
                "plaintext ldap:// is forbidden by default; use ldaps://, enable use_starttls, or explicitly set allow_insecure_plaintext = true for dev",
            ));
        }
        if !self.user_filter.contains("{username}") {
            return Err(AuthError::config("LDAP user_filter must contain {username}"));
        }
        Ok(())
    }
}

/// Connectivity probe summary returned by [`LdapProvider::probe`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapProbeResult {
    pub url: String,
    pub user_base_dn: String,
    pub latency_ms: u64,
}

/// Identity verified against an LDAP directory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapVerifiedIdentity {
    /// Immutable external subject identifier (`objectGUID` UUID, `entryUUID`, `ipaUniqueID`,
    /// or normalized lowercase DN fallback) used as `UserRecord::external_sub`.
    pub subject: String,
    /// Current Distinguished Name of the directory entry.
    pub dn: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: BTreeSet<String>,
    pub attributes: BTreeMap<String, String>,
}

/// Escapes all characters prohibited in LDAP search filter assertion values per **RFC 4515 §3**:
/// `\` (`\5c`), `*` (`\2a`), `(` (`\28`), `)` (`\29`), `\0` (`\00`), and non-ASCII bytes.
///
/// # Examples
///
/// ```
/// use unbatch_auth::providers::ldap::escape_ldap_filter;
///
/// assert_eq!(escape_ldap_filter("admin)(|(uid=*"), r"admin\29\28|\28uid=\2a");
/// ```
#[must_use]
pub fn escape_ldap_filter(input: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(input.len() + 8);
    for b in input.as_bytes() {
        match *b {
            b'\\' => out.push_str(r"\5c"),
            b'*' => out.push_str(r"\2a"),
            b'(' => out.push_str(r"\28"),
            b')' => out.push_str(r"\29"),
            0x00 => out.push_str(r"\00"),
            0x20..=0x7e => out.push(char::from(*b)),
            other => {
                let _ = write!(&mut out, r"\{other:02x}");
            }
        }
    }
    out
}

/// Builds a safe LDAP search filter by replacing `{username}` with its RFC 4515-escaped value.
#[must_use]
pub fn build_user_search_filter(template: &str, username: &str) -> String {
    template.replace("{username}", &escape_ldap_filter(username))
}

/// Builds an Active Directory recursive nested group filter using `LDAP_MATCHING_RULE_IN_CHAIN`.
#[must_use]
pub fn build_ad_nested_groups_filter(user_dn: &str) -> String {
    format!("(&(objectClass=group)(member:{AD_NESTED_MEMBER_OF_OID}:={}))", escape_ldap_filter(user_dn))
}

/// Checks whether an Active Directory `userAccountControl` attribute marks the account as disabled.
#[must_use]
pub fn is_ad_account_disabled(uac_value: Option<&str>) -> bool {
    let Some(raw) = uac_value else {
        return false;
    };
    match raw.trim().parse::<u64>() {
        Ok(flags) => (flags & AD_UAC_ACCOUNT_DISABLE) != 0,
        Err(_) => true,
    }
}

/// Formats a 16-byte Active Directory `objectGUID` (mixed-endian Microsoft layout) as lowercase UUID string.
#[must_use]
pub fn format_ad_object_guid(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let d2 = u16::from_le_bytes(bytes[4..6].try_into().ok()?);
    let d3 = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Extracts the `CN=` attribute value from the leading RDN of an LDAP Distinguished Name
/// (supporting `+` multi-valued RDNs and RFC 4514 `\XX` multi-byte UTF-8 hex escapes).
#[must_use]
pub fn extract_cn_from_dn(dn: &str) -> Option<String> {
    let mut parts = split_unescaped(dn, ',');
    let first_rdn = parts.next()?.trim();
    for ava in split_unescaped(first_rdn, '+') {
        let Some((attr, val)) = ava.trim().split_once('=') else {
            continue;
        };
        if attr.trim().eq_ignore_ascii_case("cn") {
            let unescaped = unescape_dn_value(val.trim());
            let trimmed = unescaped.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn split_unescaped(s: &str, sep: char) -> impl Iterator<Item = &str> {
    let mut indices = Vec::new();
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == sep {
            indices.push(idx);
        }
    }
    let mut start = 0usize;
    let mut chunks = Vec::with_capacity(indices.len() + 1);
    for idx in indices {
        chunks.push(&s[start..idx]);
        start = idx + sep.len_utf8();
    }
    chunks.push(&s[start..]);
    chunks.into_iter()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Unescapes an RFC 4514 DN value including multi-byte UTF-8 `\XX` hex sequences (e.g. Cyrillic AD groups).
fn unescape_dn_value(val: &str) -> String {
    let bytes = val.as_bytes();
    let mut out = String::with_capacity(val.len());
    let mut hex_buf: Vec<u8> = Vec::new();
    let mut i = 0usize;

    let flush_hex = |hex_buf: &mut Vec<u8>, out: &mut String| {
        if !hex_buf.is_empty() {
            out.push_str(&String::from_utf8_lossy(hex_buf));
            hex_buf.clear();
        }
    };

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                hex_buf.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            flush_hex(&mut hex_buf, &mut out);
            i += 1;
            if i < bytes.len() {
                let Some(ch) = val[i..].chars().next() else {
                    break;
                };
                out.push(ch);
                i += ch.len_utf8();
            }
        } else {
            flush_hex(&mut hex_buf, &mut out);
            let Some(ch) = val[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    flush_hex(&mut hex_buf, &mut out);
    out
}

fn get_attr_ci<'a, V>(attrs: &'a std::collections::HashMap<String, Vec<V>>, name: &str) -> Option<&'a Vec<V>> {
    attrs.get(name).or_else(|| attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

fn normalize_dn_for_suffix(dn: &str) -> String {
    split_unescaped(dn, ',').map(|part| part.trim().to_ascii_lowercase()).collect::<Vec<_>>().join(",")
}

fn dn_is_within_base(dn: &str, base_dn: &str) -> bool {
    let dn_norm = normalize_dn_for_suffix(dn);
    let base_norm = normalize_dn_for_suffix(base_dn);
    if dn_norm == base_norm {
        return true;
    }
    dn_norm.ends_with(&format!(",{base_norm}"))
}

/// Checks whether the user's groups satisfy an optional `allowed_groups` whitelist
/// (case-insensitive matching against either CN or full DN).
#[must_use]
pub fn matches_allowed_groups(user_groups: &BTreeSet<String>, allowed_groups: &BTreeSet<String>) -> bool {
    if allowed_groups.is_empty() {
        return true;
    }
    user_groups.iter().any(|g| {
        if allowed_groups.iter().any(|a| a.eq_ignore_ascii_case(g)) {
            return true;
        }
        extract_cn_from_dn(g).is_some_and(|cn| allowed_groups.iter().any(|a| a.eq_ignore_ascii_case(&cn)))
    })
}

fn extract_immutable_subject(entry: &SearchEntry, configured_attr: Option<&str>) -> String {
    if let Some(attr) = configured_attr {
        if let Some(bin) = get_attr_ci(&entry.bin_attrs, attr).and_then(|v| v.first()) {
            if let Some(uuid) = format_ad_object_guid(bin) {
                return format!("guid:{uuid}");
            }
            if !bin.is_empty() {
                return format!("bin:{}", hex::encode(bin));
            }
        }
        if let Some(s) = get_attr_ci(&entry.attrs, attr).and_then(|v| v.first())
            && !s.trim().is_empty()
        {
            return s.trim().to_ascii_lowercase();
        }
    }
    // Auto-detect standard immutable directory identifiers: AD `objectGUID`, OpenLDAP `entryUUID`, FreeIPA `ipaUniqueID`.
    if let Some(bin) = get_attr_ci(&entry.bin_attrs, "objectGUID").and_then(|v| v.first())
        && let Some(uuid) = format_ad_object_guid(bin)
    {
        return format!("guid:{uuid}");
    }
    for attr in ["entryUUID", "ipaUniqueID"] {
        if let Some(s) = get_attr_ci(&entry.attrs, attr).and_then(|v| v.first())
            && !s.trim().is_empty()
        {
            return format!("uuid:{}", s.trim().to_ascii_lowercase());
        }
    }
    // Fallback: normalized lowercase DN (avoids case-variation duplicate accounts).
    entry.dn.trim().to_ascii_lowercase()
}

/// LDAP / Active Directory authentication provider.
#[derive(Clone)]
pub struct LdapProvider {
    config: LdapConfig,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl fmt::Debug for LdapProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapProvider")
            .field("config", &self.config)
            .field("tls_configured", &self.tls_config.is_some())
            .finish_non_exhaustive()
    }
}

impl LdapProvider {
    /// Creates a new LDAP provider after validating `config` and building its TLS client config.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `config` or custom CA PEM validation fails.
    pub fn new(mut config: LdapConfig) -> Result<Self, AuthError> {
        config.url = String::from(config.url.trim());
        config.validate()?;
        let is_tls = config.url.to_ascii_lowercase().starts_with("ldaps://") || config.use_starttls;
        let tls_config =
            if is_tls { Some(Arc::new(build_rustls_client_config(config.extra_ca_pem.as_deref())?)) } else { None };
        Ok(Self { config, tls_config })
    }

    #[must_use]
    pub fn config(&self) -> &LdapConfig {
        &self.config
    }

    /// Executes a live LDAP connectivity probe: connects (with LDAPS or `StartTLS`), binds with the
    /// configured service account, and performs a lightweight base-scope search on `user_base_dn`.
    ///
    /// # Errors
    /// Returns [`AuthError::ProviderUnavailable`] if connecting, binding, or searching fails or times out.
    pub async fn probe(&self) -> Result<LdapProbeResult, AuthError> {
        let started = std::time::Instant::now();
        let op_timeout = Duration::from_secs(self.config.op_timeout_secs.max(1));
        let total_timeout = Duration::from_secs(
            self.config
                .connect_timeout_secs
                .max(1)
                .saturating_add(self.config.op_timeout_secs.max(1).saturating_mul(2)),
        );
        tokio::time::timeout(total_timeout, self.probe_inner(op_timeout))
            .await
            .map_err(|_| AuthError::provider_unavailable("LDAP connectivity probe timed out"))??;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(LdapProbeResult { url: self.config.url.clone(), user_base_dn: self.config.user_base_dn.clone(), latency_ms })
    }

    async fn probe_inner(&self, op_timeout: Duration) -> Result<(), AuthError> {
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(self.config.connect_timeout_secs.max(1)))
            .set_starttls(self.config.use_starttls);
        if let Some(tls) = &self.tls_config {
            settings = settings.set_config(Arc::clone(tls));
        }
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.config.url)
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("LDAP connect failed: {e}"), e))?;
        ldap3::drive!(conn);

        ldap.with_timeout(op_timeout)
            .simple_bind(&self.config.bind_dn, self.config.bind_password.expose())
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("LDAP service bind error: {e}"), e))?
            .success()
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("LDAP service bind rejected: {e}"), e))?;

        let (_entries, _res) = ldap
            .with_timeout(op_timeout)
            .search(&self.config.user_base_dn, Scope::Base, "(objectClass=*)", vec!["dn"])
            .await
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("LDAP base DN search failed: {e}"), e))?
            .success()
            .map_err(|e| AuthError::provider_unavailable_with_source(format!("LDAP base DN search error: {e}"), e))?;

        let _ = ldap.with_timeout(op_timeout).unbind().await;
        Ok(())
    }

    /// Authenticates `username` + `password` against the configured LDAP/AD directory.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidCredentials`] if authentication or group authorization fails, or
    /// [`AuthError::ProviderUnavailable`] if the directory server cannot be reached.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<LdapVerifiedIdentity, AuthError> {
        self.authenticate_with_reason(username, password).await.map_err(|(err, _, _)| err)
    }

    /// Authenticates `username` + `password`, returning `(AuthError, internal_audit_reason, Option<immutable_subject>)`
    /// on failure so callers can emit detailed SIEM reasons (e.g. `group_not_allowed`) and apply local
    /// lockout against the exact directory user (even on `alice` / `alice@ldap` collisions) while keeping
    /// external errors uniform (`InvalidCredentials` — no password oracle!).
    pub(crate) async fn authenticate_with_reason(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<LdapVerifiedIdentity, (AuthError, String, Option<String>)> {
        if username.trim().is_empty() || password.is_empty() {
            return Err((AuthError::InvalidCredentials, "empty_credentials".into(), None));
        }

        let op_timeout = Duration::from_secs(self.config.op_timeout_secs.max(1));
        let total_timeout = Duration::from_secs(
            self.config
                .connect_timeout_secs
                .max(1)
                .saturating_add(self.config.op_timeout_secs.max(1).saturating_mul(4)),
        );

        tokio::time::timeout(total_timeout, self.authenticate_inner(username, password, op_timeout)).await.map_err(
            |_| {
                let err = AuthError::provider_unavailable("LDAP authentication timed out");
                (err, "ldap_timeout".into(), None)
            },
        )?
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequential LDAP service bind, user lookup, credential bind, and group extraction"
    )]
    async fn authenticate_inner(
        &self,
        username: &str,
        password: &SecretString,
        op_timeout: Duration,
    ) -> Result<LdapVerifiedIdentity, (AuthError, String, Option<String>)> {
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(self.config.connect_timeout_secs.max(1)))
            .set_starttls(self.config.use_starttls);
        if let Some(tls) = &self.tls_config {
            settings = settings.set_config(Arc::clone(tls));
        }

        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.config.url).await.map_err(|e| {
            let msg = format!("LDAP connect failed: {e}");
            (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, None)
        })?;
        ldap3::drive!(conn);

        // 1. Bind with service account (one-shot `with_timeout` applied before every LDAP call!).
        ldap.with_timeout(op_timeout)
            .simple_bind(&self.config.bind_dn, self.config.bind_password.expose())
            .await
            .map_err(|e| {
                let msg = format!("LDAP service bind error: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, None)
            })?
            .success()
            .map_err(|e| {
                let msg = format!("LDAP service bind rejected: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, None)
            })?;

        // 2. Search for the user with RFC 4515-escaped username and request immutable subject attributes.
        let filter = build_user_search_filter(&self.config.user_filter, username);
        let mut requested_attrs: Vec<&str> = vec![
            self.config.display_name_attribute.as_str(),
            self.config.email_attribute.as_str(),
            self.config.group_member_attribute.as_str(),
            "userAccountControl",
            "objectGUID",
            "entryUUID",
            "ipaUniqueID",
        ];
        if let Some(sub_attr) = self.config.subject_attribute.as_deref() {
            requested_attrs.push(sub_attr);
        }
        for ldap_attr in self.config.attribute_map.values() {
            requested_attrs.push(ldap_attr.as_str());
        }

        let (entries, _res) = ldap
            .with_timeout(op_timeout)
            .search(&self.config.user_base_dn, Scope::Subtree, &filter, requested_attrs)
            .await
            .map_err(|e| {
                let msg = format!("LDAP user search failed: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, None)
            })?
            .success()
            .map_err(|e| {
                let msg = format!("LDAP user search error: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, None)
            })?;

        let mut iter = entries.into_iter();
        let (Some(raw_entry), None) = (iter.next(), iter.next()) else {
            let _ = ldap.with_timeout(op_timeout).unbind().await;
            return Err((AuthError::InvalidCredentials, "ldap_user_not_found_or_ambiguous".into(), None));
        };

        let entry = SearchEntry::construct(raw_entry);
        let user_dn = entry.dn.clone();
        if user_dn.trim().is_empty() {
            let _ = ldap.with_timeout(op_timeout).unbind().await;
            return Err((AuthError::InvalidCredentials, "ldap_empty_user_dn".into(), None));
        }

        let subject = extract_immutable_subject(&entry, self.config.subject_attribute.as_deref());

        // 3. Check AD disabled flag (case-insensitive attribute lookup).
        if self.config.check_ad_uac_disabled {
            let uac = get_attr_ci(&entry.attrs, "userAccountControl").and_then(|v| v.first()).map(String::as_str);
            if is_ad_account_disabled(uac) {
                let _ = ldap.with_timeout(op_timeout).unbind().await;
                return Err((AuthError::InvalidCredentials, "ldap_account_disabled".into(), Some(subject)));
            }
        }

        // 4. Authenticate user FIRST by binding as user_dn with the supplied password.
        let bind_res = ldap.with_timeout(op_timeout).simple_bind(&user_dn, password.expose()).await.map_err(|e| {
            let msg = format!("LDAP user bind transport error: {e}");
            (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
        })?;
        if bind_res.success().is_err() {
            let _ = ldap.with_timeout(op_timeout).unbind().await;
            return Err((AuthError::InvalidCredentials, "invalid_password".into(), Some(subject)));
        }

        let display_name =
            get_attr_ci(&entry.attrs, &self.config.display_name_attribute).and_then(|v| v.first()).cloned();
        let email = get_attr_ci(&entry.attrs, &self.config.email_attribute).and_then(|v| v.first()).cloned();

        // Scope `memberOf` to `group_base_dn` when set (prevents cross-OU bare-CN spoofing).
        let mut groups = BTreeSet::new();
        let mut group_match_set = BTreeSet::new();
        if let Some(member_of) = get_attr_ci(&entry.attrs, &self.config.group_member_attribute) {
            for dn in member_of {
                if let Some(base) = &self.config.group_base_dn
                    && !dn_is_within_base(dn, base)
                {
                    continue;
                }
                group_match_set.insert(dn.clone());
                if self.config.use_full_group_dns {
                    groups.insert(normalize_dn_for_suffix(dn));
                } else if let Some(cn) = extract_cn_from_dn(dn) {
                    group_match_set.insert(cn.clone());
                    groups.insert(cn);
                } else {
                    groups.insert(dn.clone());
                }
            }
        }

        let mut attributes = BTreeMap::new();
        for (target_key, ldap_attr) in &self.config.attribute_map {
            if let Some(val) = get_attr_ci(&entry.attrs, ldap_attr).and_then(|v| v.first())
                && !val.is_empty()
            {
                attributes.insert(target_key.clone(), val.clone());
            }
        }

        // 5. Optional AD nested groups lookup with `SimplePagedResults` — fail closed on error
        //    so transient DC failures never silently wipe a user's groups!
        if self.config.nested_groups {
            ldap.with_timeout(op_timeout)
                .simple_bind(&self.config.bind_dn, self.config.bind_password.expose())
                .await
                .map_err(|e| {
                    let msg = format!("LDAP nested-group service rebind error: {e}");
                    (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
                })?
                .success()
                .map_err(|e| {
                    let msg = format!("LDAP nested-group service rebind rejected: {e}");
                    (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
                })?;

            let group_base = self.config.group_base_dn.as_deref().unwrap_or(&self.config.user_base_dn);
            let nested_filter = build_ad_nested_groups_filter(&user_dn);
            let adapters: Vec<Box<dyn Adapter<String, Vec<String>>>> =
                vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(LDAP_PAGE_SIZE))];
            let mut stream = ldap
                .with_timeout(op_timeout)
                .streaming_search_with(adapters, group_base, Scope::Subtree, &nested_filter, vec!["cn".to_owned()])
                .await
                .map_err(|e| {
                    let msg = format!("LDAP nested-group paged search failed: {e}");
                    (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
                })?;

            while let Some(raw) = stream.next().await.map_err(|e| {
                let msg = format!("LDAP nested-group page fetch failed: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
            })? {
                let ge = SearchEntry::construct(raw);
                group_match_set.insert(ge.dn.clone());
                if self.config.use_full_group_dns {
                    groups.insert(normalize_dn_for_suffix(&ge.dn));
                } else if let Some(cn) = get_attr_ci(&ge.attrs, "cn").and_then(|v| v.first()) {
                    group_match_set.insert(cn.clone());
                    groups.insert(cn.clone());
                } else if let Some(cn) = extract_cn_from_dn(&ge.dn) {
                    group_match_set.insert(cn.clone());
                    groups.insert(cn);
                }
            }
            stream.finish().await.success().map_err(|e| {
                let msg = format!("LDAP nested-group search completion error: {e}");
                (AuthError::provider_unavailable_with_source(msg.clone(), e), msg, Some(subject.clone()))
            })?;
        }

        let _ = ldap.with_timeout(op_timeout).unbind().await;

        // 6. Enforce allowed_groups whitelist (case-insensitive): return InvalidCredentials
        //    externally to prevent password-verification oracle while auditing `group_not_allowed`!
        if !matches_allowed_groups(&group_match_set, &self.config.allowed_groups) {
            return Err((AuthError::InvalidCredentials, "group_not_allowed".into(), Some(subject)));
        }

        Ok(LdapVerifiedIdentity {
            subject,
            dn: user_dn,
            username: username.to_owned(),
            display_name,
            email,
            groups,
            attributes,
        })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn rfc4515_filter_escaping_neutralizes_ldap_injection() {
        let payload = "admin)(|(uid=*";
        let escaped = escape_ldap_filter(payload);
        assert_eq!(escaped, r"admin\29\28|\28uid=\2a");
        let filter = build_user_search_filter("(&(objectClass=user)(sAMAccountName={username}))", payload);
        assert_eq!(filter, r"(&(objectClass=user)(sAMAccountName=admin\29\28|\28uid=\2a))");
        assert_eq!(escape_ldap_filter("a\\b\0c"), r"a\5cb\00c");
    }

    #[test]
    fn plaintext_ldap_and_missing_host_forbidden_by_default() {
        let cfg = LdapConfig::active_directory(
            "ldap://ad.example.local:389",
            "cn=svc,dc=example,dc=local",
            SecretString::new("secret"),
            "dc=example,dc=local",
        );
        assert!(cfg.validate().is_err());

        let no_host = LdapConfig::active_directory(
            "ldaps://",
            "cn=svc,dc=example,dc=local",
            SecretString::new("secret"),
            "dc=example,dc=local",
        );
        assert!(no_host.validate().is_err());

        let mut starttls_cfg = cfg.clone();
        starttls_cfg.use_starttls = true;
        assert!(starttls_cfg.validate().is_ok());

        let mut ldaps_cfg = cfg.clone();
        ldaps_cfg.url = "ldaps://ad.example.local:636".into();
        assert!(ldaps_cfg.validate().is_ok());

        // IPv6 literals MUST be accepted (and empty/unclosed brackets rejected).
        let mut ipv6_cfg = cfg.clone();
        ipv6_cfg.url = "ldaps://[::1]:636".into();
        assert!(ipv6_cfg.validate().is_ok());
        ipv6_cfg.url = "ldaps://[2001:db8::1]:636".into();
        assert!(ipv6_cfg.validate().is_ok());
        ipv6_cfg.url = "ldaps://[]:636".into();
        assert!(ipv6_cfg.validate().is_err());
        ipv6_cfg.url = "ldaps://[::1".into();
        assert!(ipv6_cfg.validate().is_err());

        // dn_is_within_base handles OpenLDAP/AD comma-spacing differences cleanly.
        assert!(dn_is_within_base("CN=BI_Admins, OU=Groups, DC=corp, DC=kz", "ou=groups,dc=corp,dc=kz"));
        assert!(!dn_is_within_base("CN=BI_Admins,OU=FakeGroups,DC=corp,DC=kz", "ou=groups,dc=corp,dc=kz"));

        let mut dev_cfg = cfg;
        dev_cfg.allow_insecure_plaintext = true;
        assert!(dev_cfg.validate().is_ok());
    }

    #[test]
    fn ad_uac_disabled_dn_hex_unescaping_multivalued_rdn_and_guid_formatting() {
        assert!(!is_ad_account_disabled(Some("512")));
        assert!(is_ad_account_disabled(Some("514")));
        assert!(is_ad_account_disabled(Some("not-a-number")));
        assert!(!is_ad_account_disabled(None));

        assert_eq!(extract_cn_from_dn("CN=BI_Admins,OU=Groups,DC=corp,DC=kz").as_deref(), Some("BI_Admins"));
        assert_eq!(extract_cn_from_dn(r"CN=Finance\, HQ,OU=Groups,DC=corp").as_deref(), Some("Finance, HQ"));
        // RFC 4514 \XX UTF-8 Cyrillic group name ("Аналитика" prefix "Ан" = D0 90 D0 BD)
        assert_eq!(extract_cn_from_dn(r"CN=\D0\90\D0\BD,OU=Groups,DC=corp").as_deref(), Some("Ан"));
        // Multi-valued RDN (`+`)
        assert_eq!(extract_cn_from_dn("uid=42+CN=MultiRdnGroup,OU=Groups,DC=corp").as_deref(), Some("MultiRdnGroup"));
        assert_eq!(extract_cn_from_dn("OU=Users,DC=corp"), None);

        // Microsoft mixed-endian objectGUID formatting
        let guid_bytes: [u8; 16] = [
            0x78, 0x56, 0x34, 0x12, // 12345678
            0xbc, 0x9a, // 9abc
            0xf0, 0xde, // def0
            0x12, 0x34, // 1234
            0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
        ];
        assert_eq!(format_ad_object_guid(&guid_bytes).as_deref(), Some("12345678-9abc-def0-1234-56789abcdef0"));
    }

    #[test]
    fn allowed_groups_whitelist_matches_case_insensitively() {
        let user_groups: BTreeSet<String> = ["BI_Analysts".into(), "CN=BI_Admins,OU=Groups,DC=corp".into()].into();
        let allowed_cn: BTreeSet<String> = ["bi_admins".into()].into();
        let allowed_other: BTreeSet<String> = ["Security_Ops".into()].into();

        assert!(matches_allowed_groups(&user_groups, &BTreeSet::new()));
        assert!(matches_allowed_groups(&user_groups, &allowed_cn));
        assert!(!matches_allowed_groups(&user_groups, &allowed_other));
    }

    #[tokio::test]
    async fn empty_password_is_immediately_rejected_without_network() {
        let cfg = LdapConfig::active_directory(
            "ldaps://127.0.0.1:1",
            "cn=svc,dc=corp",
            SecretString::new("svc-pass"),
            "dc=corp",
        );
        let provider = LdapProvider::new(cfg).unwrap();
        let err = provider.authenticate("alice", &SecretString::new("")).await.unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredentials));
    }
}
