#![no_main]

use libfuzzer_sys::fuzz_target;
use unbatch_auth::audit::cef::{CefCustomField, CefFormatter, MaskPolicy, escape_cef_ext, escape_cef_header};
use unbatch_auth::{AuditEvent, AuditEventType, AuditOutcome, AuthMethod};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let escaped_hdr = escape_cef_header(text);
    assert!(!escaped_hdr.contains('\r') && !escaped_hdr.contains('\n'), "CEF header escape leaked raw CR/LF");

    let escaped_ext = escape_cef_ext(text);
    assert!(!escaped_ext.contains('\r') && !escaped_ext.contains('\n'), "CEF ext escape leaked raw CR/LF");

    let mut parts = text.split('\0');
    let product = parts.next().unwrap_or("");
    let hostname = parts.next().unwrap_or("");
    let username = parts.next().unwrap_or("");
    let ip = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("");
    let custom_val = parts.next().unwrap_or(text);
    let label = parts.next().unwrap_or("Attr");

    let formatter = CefFormatter::new(product, "0.1.0")
        .with_hostname(hostname)
        .with_custom_field(CefCustomField::new("raw_attr", 2, label, MaskPolicy::None))
        .with_custom_field(CefCustomField::new("masked_attr", 3, label, MaskPolicy::Last4))
        .with_custom_field(CefCustomField::new("hashed_attr", 4, label, MaskPolicy::Sha256Prefix));

    let event = AuditEvent::new(AuditEventType::AuthLoginFail, AuditOutcome::Failure)
        .with_actor(Some(username.to_owned()), Some(username.to_owned()))
        .with_actor_attribute("raw_attr", custom_val)
        .with_actor_attribute("masked_attr", custom_val)
        .with_actor_attribute("hashed_attr", custom_val)
        .with_method(AuthMethod::Local)
        .with_session_id(product)
        .with_ip(Some(ip.to_owned()))
        .with_reason(reason);

    let cef_line = formatter.format_cef(&event);
    assert!(cef_line.starts_with("CEF:0|"));
    assert!(!cef_line.contains('\r') && !cef_line.contains('\n'), "format_cef leaked raw CR/LF");

    let syslog_line = formatter.format_syslog_rfc5424(&event);
    assert!(!syslog_line.contains('\r') && !syslog_line.contains('\n'), "format_syslog_rfc5424 leaked raw CR/LF");
});
