use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const SIEM_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CEF_HEADER_CHARS: usize = 128;
const MAX_CEF_EXT_CHARS: usize = 512;
const MAX_CEF_MSG_CHARS: usize = 1024;
const MAX_UDP_SYSLOG_BYTES: usize = 8192;

use crate::audit::{AuditEvent, AuditSink};
use crate::crypto::sha256_hex;
use crate::error::AuthError;
use crate::tls::build_rustls_client_config;

/// Masking policy applied to sensitive custom attributes when emitting CEF events
/// (e.g., personal data protection policies for national IDs or email addresses).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MaskPolicy {
    /// Emit raw value (escaped for CEF).
    #[default]
    None,
    /// Emit only the last 4 characters prefixed with `***` (e.g. `***9012`).
    Last4,
    /// Emit first 12 hex characters of `SHA-256(value)` prefixed with `sha256:`.
    Sha256Prefix,
}

impl MaskPolicy {
    #[must_use]
    pub fn apply(self, value: &str) -> String {
        match self {
            Self::None => value.to_owned(),
            Self::Last4 => match value.char_indices().rev().nth(3) {
                Some((idx, _)) if idx > 0 => format!("***{}", &value[idx..]),
                _ => "***".to_owned(),
            },
            Self::Sha256Prefix => {
                let digest = sha256_hex(value.as_bytes());
                format!("sha256:{}", &digest[..12])
            }
        }
    }
}

impl fmt::Display for MaskPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Last4 => f.write_str("last4"),
            Self::Sha256Prefix => f.write_str("sha256_prefix"),
        }
    }
}

/// Maps an optional attribute from `AuditEvent::actor_attributes` or `AuditEvent::details`
/// into a CEF custom string slot (`cs2`, `cs3`, ...).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CefCustomField {
    /// Attribute key to look up (checked in `actor_attributes` first, then `details`).
    pub attribute_key: String,
    /// CEF custom string slot index (2..=6; slot 1 is reserved for `AuthMethod`).
    pub slot: u8,
    /// Human-readable CEF label (`cs<slot>Label`).
    pub label: String,
    /// Optional masking policy for PII compliance.
    pub mask: MaskPolicy,
}

impl CefCustomField {
    #[must_use]
    pub fn new(attribute_key: impl Into<String>, slot: u8, label: impl Into<String>, mask: MaskPolicy) -> Self {
        Self { attribute_key: attribute_key.into(), slot, label: label.into(), mask }
    }
}

/// Configuration for CEF + Syslog RFC 5424 formatting.
///
/// # Examples
///
/// ```
/// use unbatch_auth::audit::cef::{CefCustomField, CefFormatter, MaskPolicy};
/// use unbatch_auth::{AuditEvent, AuditEventType, AuditOutcome, AuthMethod};
///
/// let formatter = CefFormatter::new("demo-app", "1.0")
///     .with_custom_field(CefCustomField::new("tenant_id", 2, "Tenant", MaskPolicy::None));
/// let event = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
///     .with_actor(Some("u-1".into()), Some("alice".into()))
///     .with_actor_attribute("tenant_id", "acme")
///     .with_method(AuthMethod::Local);
/// let line = formatter.format_cef(&event);
/// assert!(line.starts_with("CEF:0|Unbatch|demo-app|1.0|AUTH_LOGIN_OK|"));
/// assert!(line.contains("cs2=acme cs2Label=Tenant"));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CefFormatter {
    pub device_vendor: String,
    pub device_product: String,
    pub device_version: String,
    pub hostname: String,
    /// Syslog facility (default 10 = security/authorization).
    pub facility: u8,
    /// Optional product-defined custom fields (e.g. `tenant_id`, optional regional IDs).
    pub custom_fields: Vec<CefCustomField>,
}

impl Default for CefFormatter {
    fn default() -> Self {
        Self {
            device_vendor: "Unbatch".to_owned(),
            device_product: "unbatch-auth".to_owned(),
            device_version: env!("CARGO_PKG_VERSION").to_owned(),
            hostname: "localhost".to_owned(),
            facility: 10,
            custom_fields: Vec::new(),
        }
    }
}

impl CefFormatter {
    #[must_use]
    pub fn new(product: impl Into<String>, version: impl Into<String>) -> Self {
        Self { device_product: product.into(), device_version: version.into(), ..Self::default() }
    }

    #[must_use]
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = hostname.into();
        self
    }

    #[must_use]
    pub fn with_custom_field(mut self, field: CefCustomField) -> Self {
        self.custom_fields.push(field);
        self
    }

    /// Formats an `AuditEvent` as a single CEF:0 payload line (no trailing newline).
    #[must_use]
    pub fn format_cef(&self, event: &AuditEvent) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("CEF:0|");
        write_escaped_cef_header(&mut out, &self.device_vendor, MAX_CEF_HEADER_CHARS);
        out.push('|');
        write_escaped_cef_header(&mut out, &self.device_product, MAX_CEF_HEADER_CHARS);
        out.push('|');
        write_escaped_cef_header(&mut out, &self.device_version, MAX_CEF_HEADER_CHARS);
        out.push('|');
        write_escaped_cef_header(&mut out, event.event_type.event_id(), MAX_CEF_HEADER_CHARS);
        out.push('|');
        write_escaped_cef_header(&mut out, event.event_type.display_name(), MAX_CEF_HEADER_CHARS);
        out.push('|');
        let _ = write!(&mut out, "{}|rt={}", event.severity.min(10), event.timestamp_ms);

        if let Some(ip) = event.ip_addr.as_deref().filter(|v| !v.is_empty()) {
            out.push_str(" src=");
            write_escaped_cef_ext(&mut out, ip, MAX_CEF_EXT_CHARS);
        }
        if let Some(username) = event.actor_username.as_deref().filter(|v| !v.is_empty()) {
            out.push_str(" suser=");
            write_escaped_cef_ext(&mut out, username, MAX_CEF_EXT_CHARS);
        }
        if let Some(uid) = event.actor_user_id.as_deref().filter(|v| !v.is_empty()) {
            out.push_str(" suid=");
            write_escaped_cef_ext(&mut out, uid, MAX_CEF_EXT_CHARS);
        }
        out.push_str(" outcome=");
        out.push_str(event.outcome.as_str());

        if let Some(method) = event.auth_method {
            out.push_str(" cs1=");
            write_escaped_cef_ext(&mut out, method.as_str(), MAX_CEF_EXT_CHARS);
            out.push_str(" cs1Label=AuthMethod");
        }
        if let Some(sid) = event.session_id.as_deref().filter(|v| !v.is_empty()) {
            out.push_str(" externalId=");
            write_escaped_cef_ext(&mut out, sid, MAX_CEF_EXT_CHARS);
        }

        for cf in &self.custom_fields {
            if cf.slot < 2 || cf.slot > 6 {
                continue;
            }
            let val = event
                .actor_attributes
                .get(&cf.attribute_key)
                .or_else(|| event.details.get(&cf.attribute_key))
                .map(String::as_str)
                .filter(|v| !v.is_empty());
            if let Some(raw) = val {
                let masked = cf.mask.apply(raw);
                if masked.is_empty() {
                    continue;
                }
                let _ = write!(&mut out, " cs{}=", cf.slot);
                write_escaped_cef_ext(&mut out, &masked, MAX_CEF_EXT_CHARS);
                let _ = write!(&mut out, " cs{}Label=", cf.slot);
                write_escaped_cef_ext(&mut out, &cf.label, MAX_CEF_HEADER_CHARS);
            }
        }

        if let Some(reason) = event.reason.as_deref().filter(|v| !v.is_empty()) {
            out.push_str(" msg=");
            write_escaped_cef_ext(&mut out, reason, MAX_CEF_MSG_CHARS);
        }

        out
    }

    /// Formats an `AuditEvent` wrapped in a Syslog RFC 5424 message.
    #[must_use]
    pub fn format_syslog_rfc5424(&self, event: &AuditEvent) -> String {
        let syslog_sev = cef_to_syslog_severity(event.severity);
        let facility = self.facility.min(23);
        let pri = u16::from(facility) * 8 + u16::from(syslog_sev);
        let timestamp = format_rfc3339_utc_ms(event.timestamp_ms);
        let host = sanitize_syslog_token(&self.hostname, 255);
        let app = sanitize_syslog_token(&self.device_product, 48);
        let msgid = sanitize_syslog_token(event.event_type.event_id(), 32);
        let cef = self.format_cef(event);
        format!("<{pri}>1 {timestamp} {host} {app} - {msgid} - {cef}")
    }
}

fn write_escaped_cef_header(out: &mut String, input: &str, max_chars: usize) {
    for ch in input.chars().take(max_chars) {
        match ch {
            '\\' => out.push_str(r"\\"),
            '|' => out.push_str(r"\|"),
            '\r' => out.push_str(r"\r"),
            '\n' => out.push_str(r"\n"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
}

fn write_escaped_cef_ext(out: &mut String, input: &str, max_chars: usize) {
    for ch in input.chars().take(max_chars) {
        match ch {
            '\\' => out.push_str(r"\\"),
            '=' => out.push_str(r"\="),
            '\r' => out.push_str(r"\r"),
            '\n' => out.push_str(r"\n"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Escapes `\` and `|` and strips CR/LF in CEF header fields to prevent log injection.
#[must_use]
pub fn escape_cef_header(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    write_escaped_cef_header(&mut out, input, usize::MAX);
    out
}

/// Escapes `\`, `=`, `\r`, `\n` in CEF extension values to prevent log injection.
#[must_use]
pub fn escape_cef_ext(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    write_escaped_cef_ext(&mut out, input, usize::MAX);
    out
}

fn sanitize_syslog_token(input: &str, max_len: usize) -> String {
    let s: String = input.chars().filter(|c| c.is_ascii_graphic() && !c.is_whitespace()).take(max_len).collect();
    if s.is_empty() { "-".to_owned() } else { s }
}

fn cef_to_syslog_severity(cef_sev: u8) -> u8 {
    match cef_sev {
        9..=10 => 2, // Critical
        7..=8 => 3,  // Error
        5..=6 => 4,  // Warning
        3..=4 => 5,  // Notice
        _ => 6,      // Informational
    }
}

/// Pure-Rust UTC RFC 3339 millisecond timestamp formatter (Howard Hinnant civil-from-days algorithm).
fn format_rfc3339_utc_ms(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1000);
    let ms = epoch_ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

/// Output wire format for [`FileAuditSink`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAuditFormat {
    Cef,
    SyslogRfc5424,
    Jsonl,
}

impl fmt::Display for FileAuditFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cef => f.write_str("cef"),
            Self::SyslogRfc5424 => f.write_str("syslog_rfc5424"),
            Self::Jsonl => f.write_str("jsonl"),
        }
    }
}

/// Append-only file sink (CEF, Syslog RFC 5424, or JSONL) suitable for Vector / `FluentBit` collection.
///
/// # Rotation trade-off
///
/// Each [`AuditSink::emit`] opens the target path in `O_CREAT | O_APPEND` mode, writes and flushes
/// the formatted line, and closes the descriptor inside a single `tokio::task::spawn_blocking` call
/// (avoiding multiple blocking-pool hops per event). Deliberately not caching an open file descriptor
/// preserves seamless compatibility with external `logrotate` rename/create and `copytruncate`
/// workflows without requiring `SIGHUP` coordination on Unix or holding a locked handle on Windows.
/// For high-throughput pipelines where per-event open/close latency matters, stream to a local
/// collector over [`TcpCefSink`] or [`TlsCefSink`].
#[derive(Debug)]
pub struct FileAuditSink {
    path: PathBuf,
    format: FileAuditFormat,
    formatter: CefFormatter,
    lock: Mutex<()>,
}

impl FileAuditSink {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, format: FileAuditFormat, formatter: CefFormatter) -> Self {
        Self { path: path.into(), format, formatter, lock: Mutex::new(()) }
    }
}

#[async_trait]
impl AuditSink for FileAuditSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let mut line = match self.format {
            FileAuditFormat::Cef => self.formatter.format_cef(&event),
            FileAuditFormat::SyslogRfc5424 => self.formatter.format_syslog_rfc5424(&event),
            FileAuditFormat::Jsonl => serde_json::to_string(&event)
                .map_err(|e| AuthError::storage_with_source("audit json serialize failed", e))?,
        };
        line.push('\n');
        let bytes = line.into_bytes();
        let path = self.path.clone();
        let _guard = self.lock.lock().await;
        tokio::time::timeout(
            SIEM_IO_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                let mut file =
                    opts.open(&path).map_err(|e| AuthError::storage_with_source("failed to open audit file", e))?;
                file.write_all(&bytes).map_err(|e| AuthError::storage_with_source("failed to write audit line", e))?;
                file.flush().map_err(|e| AuthError::storage_with_source("failed to flush audit file", e))?;
                Ok::<(), AuthError>(())
            }),
        )
        .await
        .map_err(|_| AuthError::storage("audit file write timed out"))?
        .map_err(|e| AuthError::storage_with_source("audit file writer task failed", e))??;
        Ok(())
    }
}

/// UDP Syslog/CEF sink with dynamic address-family resolution, socket reuse, and datagram truncation.
pub struct UdpCefSink {
    target: String,
    formatter: CefFormatter,
    socket_v4: Mutex<Option<UdpSocket>>,
    socket_v6: Mutex<Option<UdpSocket>>,
}

impl fmt::Debug for UdpCefSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpCefSink").field("target", &self.target).finish_non_exhaustive()
    }
}

impl UdpCefSink {
    #[must_use]
    pub fn new(target: impl Into<String>, formatter: CefFormatter) -> Self {
        Self { target: target.into(), formatter, socket_v4: Mutex::new(None), socket_v6: Mutex::new(None) }
    }

    async fn resolve_target(&self) -> Result<SocketAddr, AuthError> {
        let mut addrs = tokio::time::timeout(SIEM_IO_TIMEOUT, tokio::net::lookup_host(&self.target))
            .await
            .map_err(|_| AuthError::storage("udp syslog DNS lookup timed out"))?
            .map_err(|e| AuthError::storage_with_source("udp syslog target lookup failed", e))?;
        addrs.next().ok_or_else(|| AuthError::storage("udp syslog target resolved to no addresses"))
    }
}

#[async_trait]
impl AuditSink for UdpCefSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let full_msg = self.formatter.format_syslog_rfc5424(&event);
        let msg = truncate_utf8_bytes(&full_msg, MAX_UDP_SYSLOG_BYTES);
        let target_addr = self.resolve_target().await?;

        let (slot, bind_addr) =
            if target_addr.is_ipv6() { (&self.socket_v6, "[::]:0") } else { (&self.socket_v4, "0.0.0.0:0") };

        let mut guard = slot.lock().await;
        let socket = if let Some(s) = guard.as_ref() {
            s
        } else {
            let sock =
                UdpSocket::bind(bind_addr).await.map_err(|e| AuthError::storage_with_source("udp bind failed", e))?;
            guard.insert(sock)
        };
        let res = tokio::time::timeout(SIEM_IO_TIMEOUT, socket.send_to(msg.as_bytes(), target_addr)).await;
        match res {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                *guard = None;
                Err(AuthError::storage_with_source("udp syslog send failed", e))
            }
            Err(_) => {
                *guard = None;
                Err(AuthError::storage("udp syslog send timed out"))
            }
        }
    }
}

/// Syslog framing mode for TCP and TLS SIEM transports (RFC 6587 / RFC 5425).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemFraming {
    /// RFC 5425 / RFC 6587 §3.4.1 octet-counting (`<byte_len> <msg>`).
    OctetCounted,
    /// RFC 6587 §3.4.2 non-transparent newline-delimited (`<msg>\n`).
    Newline,
}

impl SiemFraming {
    #[must_use]
    pub fn frame(self, msg: &str) -> String {
        match self {
            Self::OctetCounted => format!("{} {msg}", msg.len()),
            Self::Newline => format!("{msg}\n"),
        }
    }
}

impl fmt::Display for SiemFraming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OctetCounted => f.write_str("octet_counted"),
            Self::Newline => f.write_str("newline"),
        }
    }
}

/// TCP Syslog/CEF sink (RFC 5424 frames) with configurable framing (default newline-delimited),
/// bounded I/O timeouts, and persistent connection reuse (automatically reconnecting once on broken pipe).
pub struct TcpCefSink {
    target: String,
    formatter: CefFormatter,
    framing: SiemFraming,
    conn: Mutex<Option<TcpStream>>,
}

impl fmt::Debug for TcpCefSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpCefSink")
            .field("target", &self.target)
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

impl TcpCefSink {
    #[must_use]
    pub fn new(target: impl Into<String>, formatter: CefFormatter) -> Self {
        Self { target: target.into(), formatter, framing: SiemFraming::Newline, conn: Mutex::new(None) }
    }

    #[must_use]
    pub fn with_framing(mut self, framing: SiemFraming) -> Self {
        self.framing = framing;
        self
    }

    async fn connect(&self) -> Result<TcpStream, AuthError> {
        tokio::time::timeout(SIEM_IO_TIMEOUT, TcpStream::connect(&self.target))
            .await
            .map_err(|_| AuthError::storage("tcp syslog connect timed out"))?
            .map_err(|e| AuthError::storage_with_source("tcp syslog connect failed", e))
    }
}

#[async_trait]
impl AuditSink for TcpCefSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let msg = self.formatter.format_syslog_rfc5424(&event);
        let framed = self.framing.frame(&msg);
        let bytes = framed.as_bytes();

        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            // Detect peer-closed (FIN/RST) idle connections before writing into a dead kernel buffer.
            if let Some(stream) = guard.as_ref() {
                let mut probe = [0u8; 1];
                match stream.try_read(&mut probe) {
                    Ok(0) => {
                        *guard = None;
                    }
                    Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => {
                        *guard = None;
                    }
                    _ => {}
                }
            }
            let stream = match guard.as_mut() {
                Some(s) => s,
                None => guard.insert(self.connect().await?),
            };
            let res = tokio::time::timeout(SIEM_IO_TIMEOUT, async {
                stream.write_all(bytes).await?;
                stream.flush().await
            })
            .await;
            match res {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(AuthError::storage_with_source("tcp syslog write failed", e));
                    }
                }
                Err(_) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(AuthError::storage("tcp syslog write timed out"));
                    }
                }
            }
        }
        Ok(())
    }
}

/// TLS Syslog/CEF sink (RFC 5425 over rustls with optional custom CA), configurable framing
/// (default RFC 5425 octet-counting), bounded I/O timeouts, and persistent connection reuse
/// (automatically reconnecting once on broken pipe).
pub struct TlsCefSink {
    target: String,
    server_name_raw: String,
    server_name: rustls_pki_types::ServerName<'static>,
    formatter: CefFormatter,
    framing: SiemFraming,
    connector: TlsConnector,
    conn: Mutex<Option<TlsStream<TcpStream>>>,
}

impl fmt::Debug for TlsCefSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCefSink")
            .field("target", &self.target)
            .field("server_name", &self.server_name_raw)
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

impl TlsCefSink {
    /// Creates a new TLS Syslog/CEF sink, eagerly validating `server_name` and optional `extra_ca_pem`.
    ///
    /// # Errors
    /// Returns [`AuthError::Config`] if `server_name` or `extra_ca_pem` is invalid.
    pub fn new(
        target: impl Into<String>,
        server_name: impl Into<String>,
        formatter: CefFormatter,
        extra_ca_pem: Option<&str>,
    ) -> Result<Self, AuthError> {
        let server_name_raw = server_name.into();
        let parsed_name = rustls_pki_types::ServerName::try_from(server_name_raw.clone())
            .map_err(|e| AuthError::config_with_source("invalid TLS server name", e))?;
        let config = build_rustls_client_config(extra_ca_pem)?;
        Ok(Self {
            target: target.into(),
            server_name_raw,
            server_name: parsed_name,
            formatter,
            framing: SiemFraming::OctetCounted,
            connector: TlsConnector::from(Arc::new(config)),
            conn: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn with_framing(mut self, framing: SiemFraming) -> Self {
        self.framing = framing;
        self
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>, AuthError> {
        let tcp = tokio::time::timeout(SIEM_IO_TIMEOUT, TcpStream::connect(&self.target))
            .await
            .map_err(|_| AuthError::storage("tls syslog connect timed out"))?
            .map_err(|e| AuthError::storage_with_source("tls syslog connect failed", e))?;
        tokio::time::timeout(SIEM_IO_TIMEOUT, self.connector.connect(self.server_name.clone(), tcp))
            .await
            .map_err(|_| AuthError::storage("tls syslog handshake timed out"))?
            .map_err(|e| AuthError::storage_with_source("tls syslog handshake failed", e))
    }
}

#[async_trait]
impl AuditSink for TlsCefSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), AuthError> {
        let msg = self.formatter.format_syslog_rfc5424(&event);
        let frame = self.framing.frame(&msg);
        let bytes = frame.as_bytes();

        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            // Drain pending TLS post-handshake records (e.g. TLS 1.3 `NewSessionTicket` / `KeyUpdate`)
            // and detect peer closure (TLS 1.3 encrypted `close_notify`, TLS 1.2 alert, abrupt TCP FIN,
            // or RST) via `AsyncRead::poll_read` BEFORE writing a frame into a half-closed socket.
            if let Some(tls_stream) = guard.as_mut() {
                let mut cx = Context::from_waker(Waker::noop());
                let mut buf = [0u8; 64];
                let mut is_dead = false;
                for _ in 0..8 {
                    let mut read_buf = ReadBuf::new(&mut buf);
                    match Pin::new(&mut *tls_stream).poll_read(&mut cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            if read_buf.filled().is_empty() {
                                is_dead = true;
                                break;
                            }
                        }
                        Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Poll::Ready(Err(_)) => {
                            is_dead = true;
                            break;
                        }
                        Poll::Pending => break,
                    }
                }
                if is_dead {
                    *guard = None;
                }
            }
            let tls = match guard.as_mut() {
                Some(s) => s,
                None => guard.insert(self.connect().await?),
            };
            let res = tokio::time::timeout(SIEM_IO_TIMEOUT, async {
                tls.write_all(bytes).await?;
                tls.flush().await
            })
            .await;
            match res {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(AuthError::storage_with_source("tls syslog write failed", e));
                    }
                }
                Err(_) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(AuthError::storage("tls syslog write timed out"));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use super::*;
    use crate::audit::{AuditEventType, AuditOutcome};
    use crate::principal::AuthMethod;

    #[test]
    fn cef_escapes_log_injection_characters() {
        let fmt = CefFormatter::new("demo|prod", "1.0");
        let event = AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
            .with_actor(Some("u-1".into()), Some("alice=admin\r\nFAKE=1".into()))
            .with_method(AuthMethod::Local)
            .with_ip(Some("192.0.2.10".into()))
            .with_reason("bad\\pass=1\ninjected");

        let line = fmt.format_cef(&event);
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(line.starts_with(r"CEF:0|Unbatch|demo\|prod|1.0|AUTH_LOGIN_FAIL|"));
        assert!(line.contains(r"suser=alice\=admin\r\nFAKE\=1"));
        assert!(line.contains(r"msg=bad\\pass\=1\ninjected"));
    }

    #[test]
    fn cef_custom_fields_and_masking_are_opt_in() {
        let default_fmt = CefFormatter::new("global-app", "0.1");
        let event = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-1".into()), Some("bob".into()))
            .with_actor_attribute("iin", "900101300123")
            .with_method(AuthMethod::Local);

        // By default, unconfigured product attributes are NOT emitted.
        let default_line = default_fmt.format_cef(&event);
        assert!(!default_line.contains("cs2="));
        assert!(!default_line.contains("900101300123"));

        // When a product configures a custom field with masking, it IS emitted masked.
        let kz_fmt = CefFormatter::new("demo-app", "0.1").with_custom_field(CefCustomField::new(
            "iin",
            2,
            "IIN",
            MaskPolicy::Last4,
        ));
        let kz_line = kz_fmt.format_cef(&event);
        assert!(kz_line.contains("cs2=***0123 cs2Label=IIN"));
        assert!(!kz_line.contains("900101300123"));
    }

    #[test]
    fn syslog_rfc5424_timestamp_formatting() {
        // 1970-01-01T00:00:00.000Z
        assert_eq!(format_rfc3339_utc_ms(0), "1970-01-01T00:00:00.000Z");
        // 2026-12-09T00:00:00.123Z -> 1796774400123
        assert_eq!(format_rfc3339_utc_ms(1_796_774_400_123), "2026-12-09T00:00:00.123Z");
    }

    #[test]
    fn siem_framing_display_and_frame_formats() {
        assert_eq!(SiemFraming::OctetCounted.to_string(), "octet_counted");
        assert_eq!(SiemFraming::Newline.to_string(), "newline");
        assert_eq!(SiemFraming::OctetCounted.frame("hello"), "5 hello");
        assert_eq!(SiemFraming::Newline.frame("hello"), "hello\n");
    }

    #[tokio::test]
    async fn udp_cef_sink_delivers_rfc5424_packet() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = receiver.local_addr().unwrap();
        let sink = UdpCefSink::new(addr.to_string(), CefFormatter::new("demo-app", "0.1"));
        let event = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-1".into()), Some("alice".into()))
            .with_method(AuthMethod::Local);
        sink.emit(event).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), receiver.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let payload = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(payload.contains("CEF:0|Unbatch|demo-app|0.1|AUTH_LOGIN_OK|"));
        assert!(payload.contains("suser=alice"));
    }

    #[tokio::test]
    async fn tcp_cef_sink_reuses_connection_and_delivers_multiple_events() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            while buf.iter().fold(0usize, |acc, &b| acc + usize::from(b == b'\n')) < 2 {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8(buf).unwrap()
        });

        let sink = TcpCefSink::new(addr.to_string(), CefFormatter::new("demo-app", "0.1"));
        for user in ["alice", "bob"] {
            let ev = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some("u-1".into()), Some(user.into()))
                .with_method(AuthMethod::Local);
            sink.emit(ev).await.unwrap();
        }

        let received = tokio::time::timeout(Duration::from_secs(2), server).await.unwrap().unwrap();
        assert!(received.contains("suser=alice"));
        assert!(received.contains("suser=bob"));
    }

    #[tokio::test]
    async fn tcp_cef_sink_reconnects_after_peer_closes_connection() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // First connection: read first event, then abruptly close.
            let (mut sock1, _) = listener.accept().await.unwrap();
            let mut buf1 = [0u8; 2048];
            let n1 = sock1.read(&mut buf1).await.unwrap();
            drop(sock1);

            // Second connection: read second event after sink reconnects.
            let (mut sock2, _) = listener.accept().await.unwrap();
            let mut buf2 = [0u8; 2048];
            let n2 = sock2.read(&mut buf2).await.unwrap();
            (String::from_utf8_lossy(&buf1[..n1]).to_string(), String::from_utf8_lossy(&buf2[..n2]).to_string())
        });

        let sink = TcpCefSink::new(addr.to_string(), CefFormatter::new("demo-app", "0.1"));
        let ev1 = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-1".into()), Some("first".into()));
        sink.emit(ev1).await.unwrap();
        // Give peer time to close sock1 so the next write hits broken pipe and reconnects.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ev2 = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-2".into()), Some("second".into()));
        // Either succeeds immediately on reconnect or after one transparent retry.
        if sink.emit(ev2.clone()).await.is_err() {
            // On Windows/Linux TCP half-close may buffer one write before RST; retry once.
            sink.emit(ev2).await.unwrap();
        }

        let (r1, r2) = tokio::time::timeout(Duration::from_secs(2), server).await.unwrap().unwrap();
        assert!(r1.contains("suser=first"));
        assert!(r2.contains("suser=second"));
    }

    #[tokio::test]
    async fn udp_cef_sink_truncates_oversized_fields_preventing_emsgsize() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = receiver.local_addr().unwrap();
        let sink = UdpCefSink::new(addr.to_string(), CefFormatter::new("demo-app", "0.1"));

        let huge_user = "a".repeat(80_000);
        let huge_reason = "r".repeat(80_000);
        let event = AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
            .with_actor(Some("u-1".into()), Some(huge_user))
            .with_reason(huge_reason);
        sink.emit(event).await.expect("oversized event must be truncated, never fail with EMSGSIZE");

        let mut buf = vec![0u8; 16_384];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(n <= MAX_UDP_SYSLOG_BYTES);
        let payload = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(payload.contains("CEF:0|Unbatch|demo-app|0.1|AUTH_LOGIN_FAIL|"));
    }

    #[test]
    fn cef_skips_empty_extensions_clamps_facility_and_enforces_rfc5424_token_limits() {
        let mut fmt = CefFormatter::new("product-".repeat(12), "1.0");
        fmt.hostname = "h".repeat(300);
        fmt.facility = 250; // must clamp to 23
        let event = AuditEvent::new(AuditEventType::AuthAccessDenied, AuditOutcome::Failure)
            .with_actor(Some(String::new()), Some(String::new()))
            .with_ip(Some(String::new()))
            .with_reason("");

        let cef = fmt.format_cef(&event);
        assert!(!cef.contains("suser="));
        assert!(!cef.contains("suid="));
        assert!(!cef.contains("src="));
        assert!(!cef.contains("msg="));

        let syslog = fmt.format_syslog_rfc5424(&event);
        // facility clamped to 23, severity 6 -> syslog_sev 4 => pri = 23 * 8 + 4 = 188
        assert!(syslog.starts_with("<188>1 "));
        let parts: Vec<&str> = syslog.splitn(7, ' ').collect();
        assert_eq!(parts[2].len(), 255, "RFC 5424 hostname max 255");
        assert_eq!(parts[3].len(), 48, "RFC 5424 app-name max 48");
        assert!(parts[5].len() <= 32, "RFC 5424 msgid max 32");
    }

    #[test]
    fn tls_cef_sink_eagerly_validates_server_name_and_ca() {
        let bad_name = TlsCefSink::new("127.0.0.1:6514", "not a valid host!!", CefFormatter::default(), None);
        assert!(matches!(bad_name, Err(AuthError::Config { .. })));

        let bad_ca = TlsCefSink::new("127.0.0.1:6514", "siem.example.com", CefFormatter::default(), Some("not-pem"));
        assert!(matches!(bad_ca, Err(AuthError::Config { .. })));

        let ok = TlsCefSink::new("127.0.0.1:6514", "siem.example.com", CefFormatter::default(), None);
        assert!(ok.is_ok());
    }

    #[test]
    fn mask_policy_last4_never_leaks_four_char_or_multibyte_secrets() {
        assert_eq!(MaskPolicy::Last4.apply(""), "***");
        assert_eq!(MaskPolicy::Last4.apply("123"), "***");
        // Strictly <= 4 chars MUST NOT leak the whole secret!
        assert_eq!(MaskPolicy::Last4.apply("1234"), "***");
        assert_eq!(MaskPolicy::Last4.apply("12345"), "***2345");
        assert_eq!(MaskPolicy::Last4.apply("900101300123"), "***0123");
        // Multi-byte UTF-8 boundary safety
        assert_eq!(MaskPolicy::Last4.apply("абвг"), "***");
        assert_eq!(MaskPolicy::Last4.apply("абвгд"), "***бвгд");
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if let Ok(short) = u8::try_from(len) {
            if short < 0x80 {
                out.push(short);
            } else {
                out.push(0x81);
                out.push(short);
            }
        } else {
            let len16 = u16::try_from(len).unwrap();
            out.push(0x82);
            out.extend_from_slice(&len16.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    /// Generates a test Ed25519 CA cert + leaf server cert+key for `localhost` / `127.0.0.1`
    /// using only `ring` (zero extra dev-dependencies).
    #[expect(clippy::too_many_lines, reason = "self-contained DER X.509 test certificate generator")]
    #[expect(
        clippy::similar_names,
        reason = "CA and leaf certificate extension fields share short ASN.1 abbreviations"
    )]
    fn generate_test_tls_cert_and_key()
    -> (String, rustls_pki_types::CertificateDer<'static>, rustls_pki_types::PrivateKeyDer<'static>) {
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = ring::rand::SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

        let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]); // Ed25519 (1.3.101.112)
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
        let validity = der_tlv(0x30, &[der_tlv(0x17, b"200101000000Z"), der_tlv(0x17, b"491231235959Z")].concat());

        let make_cn = |cn: &[u8]| {
            let ava = der_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &der_tlv(0x0C, cn)].concat());
            der_tlv(0x30, &der_tlv(0x31, &ava))
        };
        let make_spki = |pk: &[u8]| {
            let mut bits = vec![0x00];
            bits.extend_from_slice(pk);
            der_tlv(0x30, &[alg_id.clone(), der_tlv(0x03, &bits)].concat())
        };
        let sign_cert = |tbs: &[u8], signer: &Ed25519KeyPair| {
            let sig = signer.sign(tbs);
            let mut sig_bits = vec![0x00];
            sig_bits.extend_from_slice(sig.as_ref());
            der_tlv(0x30, &[tbs, &alg_id, &der_tlv(0x03, &sig_bits)].concat())
        };

        let ca_name = make_cn(b"unbatch-test-ca");
        let leaf_name = make_cn(b"localhost");

        // 1. Self-signed CA certificate (BasicConstraints CA=true, KeyUsage keyCertSign).
        let ca_bc = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x13][..],
                &[0x01, 0x01, 0xFF],
                &der_tlv(0x04, &der_tlv(0x30, &[0x01, 0x01, 0xFF])),
            ]
            .concat(),
        );
        let ca_ku = der_tlv(
            0x30,
            &[&[0x06, 0x03, 0x55, 0x1D, 0x0F][..], &[0x01, 0x01, 0xFF], &der_tlv(0x04, &[0x03, 0x02, 0x01, 0x04])]
                .concat(),
        );
        let ca_exts = der_tlv(0xA3, &der_tlv(0x30, &[ca_bc, ca_ku].concat()));
        let ca_tbs = der_tlv(
            0x30,
            &[
                version.clone(),
                der_tlv(0x02, &[0x01]),
                alg_id.clone(),
                ca_name.clone(),
                validity.clone(),
                ca_name.clone(),
                make_spki(ca_kp.public_key().as_ref()),
                ca_exts,
            ]
            .concat(),
        );
        let ca_der = sign_cert(&ca_tbs, &ca_kp);

        // 2. End-entity server certificate signed by CA (CA=false, digitalSignature, serverAuth, SAN).
        let leaf_bc = der_tlv(
            0x30,
            &[&[0x06, 0x03, 0x55, 0x1D, 0x13][..], &[0x01, 0x01, 0xFF], &der_tlv(0x04, &der_tlv(0x30, &[]))].concat(),
        );
        let leaf_ku = der_tlv(
            0x30,
            &[&[0x06, 0x03, 0x55, 0x1D, 0x0F][..], &[0x01, 0x01, 0xFF], &der_tlv(0x04, &[0x03, 0x02, 0x07, 0x80])]
                .concat(),
        );
        let leaf_eku = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1D, 0x25][..],
                &der_tlv(0x04, &der_tlv(0x30, &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])),
            ]
            .concat(),
        );
        let san_val = der_tlv(0x30, &[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])].concat());
        let leaf_san = der_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x1D, 0x11][..], &der_tlv(0x04, &san_val)].concat());
        let leaf_exts = der_tlv(0xA3, &der_tlv(0x30, &[leaf_bc, leaf_ku, leaf_eku, leaf_san].concat()));
        let leaf_tbs = der_tlv(
            0x30,
            &[
                version,
                der_tlv(0x02, &[0x02]),
                alg_id.clone(),
                ca_name,
                validity,
                leaf_name,
                make_spki(leaf_kp.public_key().as_ref()),
                leaf_exts,
            ]
            .concat(),
        );
        let leaf_der = sign_cert(&leaf_tbs, &ca_kp);

        let ca_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&ca_der)
        );
        (
            ca_pem,
            rustls_pki_types::CertificateDer::from(leaf_der),
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                leaf_pkcs8.as_ref().to_vec(),
            )),
        )
    }

    #[tokio::test]
    async fn tls_cef_sink_reuses_tls13_with_session_ticket_and_reconnects_on_close_notify_and_fin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let (ca_pem, cert_der, key_der) = generate_test_tls_cert_and_key();
        #[expect(deprecated, reason = "ring avoids aws-lc-rs CMake/C++ build dependencies in tests")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut frames: Vec<(usize, String)> = Vec::new();

            // Connection 1: receive 2 frames on the SAME reused TLS 1.3 connection (even though
            // rustls ServerConnection sends TLS 1.3 NewSessionTicket records after handshake),
            // then send TLS 1.3 close_notify (wire record type 0x17!) and shut down cleanly.
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(tcp1).await.unwrap();
            let mut buf = [0u8; 4096];
            let mut acc1 = String::new();
            while !acc1.contains("suser=u2") {
                let n = tls1.read(&mut buf).await.unwrap();
                assert!(n > 0, "conn1 closed before receiving both reused frames");
                acc1.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            frames.push((1, acc1));
            tls1.shutdown().await.unwrap();
            drop(tls1);

            // Connection 2: after TLS 1.3 close_notify, sink MUST detect dead conn1 and reconnect
            // BEFORE writing u3 (no silent audit event loss!), then abruptly drop TCP (no close_notify).
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut tls2 = acceptor.accept(tcp2).await.unwrap();
            let n2 = tls2.read(&mut buf).await.unwrap();
            assert!(n2 > 0, "conn2 must receive u3");
            frames.push((2, String::from_utf8_lossy(&buf[..n2]).to_string()));
            // Abrupt drop without TLS close_notify (with unread TLS 1.3 NewSessionTicket on wire).
            drop(tls2);

            // Connection 3: after abrupt FIN behind unread NewSessionTicket, sink MUST reconnect
            // and deliver u4 without losing it!
            let (tcp3, _) = listener.accept().await.unwrap();
            let mut tls3 = acceptor.accept(tcp3).await.unwrap();
            let n3 = tls3.read(&mut buf).await.unwrap();
            assert!(n3 > 0, "conn3 must receive u4");
            frames.push((3, String::from_utf8_lossy(&buf[..n3]).to_string()));
            frames
        });

        let sink = TlsCefSink::new(addr.to_string(), "localhost", CefFormatter::new("demo-app", "0.1"), Some(&ca_pem))
            .unwrap();

        let mk = |user: &str| {
            AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
                .with_actor(Some(user.into()), Some(user.into()))
        };

        // u1 + u2 MUST reuse connection 1 despite TLS 1.3 NewSessionTicket records.
        sink.emit(mk("u1")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        sink.emit(mk("u2")).await.unwrap();

        // Wait for server to send TLS 1.3 close_notify + FIN on conn1.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.emit(mk("u3")).await.unwrap();

        // Wait for server to abruptly drop conn2.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.emit(mk("u4")).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
        assert_eq!(received.len(), 3);
        assert!(received[0].1.contains("suser=u1") && received[0].1.contains("suser=u2"));
        assert!(received[1].1.contains("suser=u3"), "u3 must not be silently lost after TLS 1.3 close_notify");
        assert!(received[2].1.contains("suser=u4"), "u4 must not be silently lost after abrupt FIN");
    }

    #[tokio::test]
    async fn file_audit_sink_appends_and_survives_external_logrotate_rename() -> Result<(), Box<dyn std::error::Error>>
    {
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let unique = uuid::Uuid::new_v4();
        let dir = std::env::temp_dir();
        let path = dir.join(format!("unbatch_auth_cef_rotate_{unique}.log"));
        let rotated = dir.join(format!("unbatch_auth_cef_rotate_{unique}.log.1"));
        let _cleanup_path = RemoveOnDrop(path.clone());
        let _cleanup_rotated = RemoveOnDrop(rotated.clone());

        let sink = FileAuditSink::new(&path, FileAuditFormat::Cef, CefFormatter::new("demo-app", "0.1"));
        let ev1 = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-1".into()), Some("before-rotate".into()));
        sink.emit(ev1).await?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode & 0o077, 0, "audit file must not be accessible to group/others (got {mode:03o})");
        }

        // Simulate external logrotate rename without SIGHUP.
        std::fs::rename(&path, &rotated)?;

        let ev2 = AuditEvent::new(AuditEventType::AuthLoginOk, AuditOutcome::Success)
            .with_actor(Some("u-2".into()), Some("after-rotate".into()));
        sink.emit(ev2).await?;

        let old_content = std::fs::read_to_string(&rotated)?;
        let new_content = std::fs::read_to_string(&path)?;

        assert!(old_content.contains("suser=before-rotate"));
        assert!(!old_content.contains("suser=after-rotate"));
        assert!(new_content.contains("suser=after-rotate"));
        Ok(())
    }
}
