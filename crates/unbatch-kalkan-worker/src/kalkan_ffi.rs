//! Isolated FFI binding to the official Kazakhstan NCA RK `KalkanCrypt` shared library
//! (`libkalkancryptwr-64.so` on Linux x86_64).
//!
//! Pinned ABI: NCA RK KalkanCrypt C SDK 2.x 29-slot `stKCFunctionsType` vtable with
//! 10-argument `X509ValidateCertificate` (`KalkanCrypt.h`).
//!
//! This module is the ONLY place in the entire `unbatch-auth` workspace permitted to use `unsafe`.
//! `KalkanEngine` is intentionally `!Send` and `!Sync` and MUST live exclusively on a single
//! dedicated OS thread with a process-global singleton guard.

#![expect(unsafe_code, reason = "isolated C FFI wrapper for libkalkancryptwr-64.so")]
#![cfg_attr(not(unix), expect(dead_code, reason = "Unix-only KalkanCrypt FFI runtime"))]

use std::ffi::{CStr, CString};
use std::mem::DropGuard;
use std::os::raw::{c_char, c_int, c_longlong, c_uchar, c_ulong, c_void};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use libloading::{Library, Symbol};
use subtle::ConstantTimeEq;

use crate::protocol::{KzCertUsage, KzKeyUsagePolicy, KzRejectCode, KzVerifiedCert, RevocationMode};

// ── Official KalkanCrypt.h constants ────────────────────────────────────────

const KCR_BUFFER_TOO_SMALL: c_ulong = 0x08F0_0005;

// Certificate store types (`X509LoadCertificateFromFile` certType argument)
const KC_CERT_CA: c_int = 0x0000_0201;
const KC_CERT_INTERMEDIATE: c_int = 0x0000_0202;

// Certificate validation modes (`X509ValidateCertificate` validType argument)
const KC_USE_NOTHING: c_int = 0x0000_0401;
const KC_USE_CRL: c_int = 0x0000_0402;
const KC_USE_OCSP: c_int = 0x0000_0404;

// KALKANCRYPTCOM_FLAGS (`VerifyData` flags argument)
const KC_SIGN_CMS: c_int = 0x0000_0002;
const KC_IN_DER: c_int = 0x0000_0008;
const KC_DETACHED_DATA: c_int = 0x0000_0040;

// `X509CertificateGetInfo` property IDs (official KalkanCrypt.h values)
const KC_CERTPROP_ISSUER_COMMONNAME: c_int = 0x0000_0806;
const KC_CERTPROP_NOTBEFORE: c_int = 0x0000_0813;
const KC_CERTPROP_NOTAFTER: c_int = 0x0000_0814;
const KC_CERTPROP_KEY_USAGE: c_int = 0x0000_0815;
const KC_CERTPROP_EXT_KEY_USAGE: c_int = 0x0000_0816;
const KC_CERTPROP_CERT_SN: c_int = 0x0000_0819;
const KC_CERTPROP_SUBJECT_DN: c_int = 0x0000_081B;

const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLDSIG_ENVELOPED_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const MAX_DECODED_INPUT_BYTES: usize = 2 * 1024 * 1024;
const OUT_META_BUF_BYTES: usize = 65_536;
const MAX_RETRY_META_BUF_BYTES: usize = 262_144;
const OUT_DATA_BUF_CINT: c_int = 2 * 1024 * 1024;
const OUT_META_BUF_CINT: c_int = 65_536;
const CRL_RESCAN_INTERVAL: Duration = Duration::from_secs(5);
const MAX_BER_DEPTH: usize = 32;
const MAX_CA_FILE_BYTES: usize = 512 * 1024;

// ASN.1 DER tags & OIDs for local CMS / X.509 inspection
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_CONSTRUCTED_OCTET_STRING: u8 = 0x24;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// Process-global singleton guard: KalkanCrypt initializes global OpenSSL/XMLSec state,
/// so at most one `KalkanEngine` may exist in a process at any time.
static ENGINE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Private RAII token owning the process-global `ENGINE_ACTIVE` singleton lock.
/// Ensures `ENGINE_ACTIVE` is reset to `false` exactly once on drop (eliminating double-reset races).
struct EngineActiveGuard;

impl EngineActiveGuard {
    fn acquire() -> Result<Self, KalkanError> {
        if ENGINE_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(KalkanError::load_failed(
                "KalkanEngine is already initialized in this process (singleton invariant)",
            ));
        }
        Ok(Self)
    }
}

impl Drop for EngineActiveGuard {
    fn drop(&mut self) {
        ENGINE_ACTIVE.store(false, Ordering::Release);
    }
}

type KcVerifyDataFn = unsafe extern "C" fn(
    alias: *const c_char,
    flags: c_int,
    in_data: *const c_char,
    in_data_len: c_int,
    inout_sign: *mut c_uchar,
    inout_sign_len: c_int,
    out_data: *mut c_char,
    out_data_len: *mut c_int,
    out_verify_info: *mut c_char,
    out_verify_info_len: *mut c_int,
    in_cert_id: c_int,
    out_cert: *mut c_char,
    out_cert_len: *mut c_int,
) -> c_ulong;

/// Complete 29-slot `stKCFunctionsType` C vtable layout matching official NCA RK KalkanCrypt SDK 2.x `KalkanCrypt.h`.
#[repr(C)]
struct KcFunctionList {
    // 0
    kc_init: Option<unsafe extern "C" fn() -> c_ulong>,
    // 1
    kc_get_tokens: *const c_void,
    // 2
    kc_get_certificates_list: *const c_void,
    // 3
    kc_load_keystore: *const c_void,
    // 4: unsigned long (*X509LoadCertificateFromFile)(char *certPath, int certType)
    x509_load_certificate_from_file:
        Option<unsafe extern "C" fn(cert_path: *const c_char, cert_type: c_int) -> c_ulong>,
    // 5
    x509_load_certificate_from_buffer: *const c_void,
    // 6
    x509_export_certificate_from_store: *const c_void,
    // 7: unsigned long (*X509CertificateGetInfo)(char *inCert, int inCertLength, int propId, unsigned char *outData, int *outDataLength)
    x509_certificate_get_info: Option<
        unsafe extern "C" fn(
            in_cert: *const c_char,
            in_cert_len: c_int,
            prop_id: c_int,
            out_data: *mut c_uchar,
            out_data_len: *mut c_int,
        ) -> c_ulong,
    >,
    // 8: unsigned long (*X509ValidateCertificate)(char *inCert, int inCertLength, int validType, char *validPath, long long checkTime, char *outInfo, int *outInfoLength, int flags, char *getResp, int *getRespLength)
    x509_validate_certificate: Option<
        unsafe extern "C" fn(
            in_cert: *const c_char,
            in_cert_len: c_int,
            valid_type: c_int,
            valid_path: *const c_char,
            check_time: c_longlong,
            out_info: *mut c_char,
            out_info_len: *mut c_int,
            flags: c_int,
            get_resp: *mut c_char,
            get_resp_len: *mut c_int,
        ) -> c_ulong,
    >,
    // 9
    hash_data: *const c_void,
    // 10
    sign_hash: *const c_void,
    // 11
    sign_data: *const c_void,
    // 12
    sign_xml: *const c_void,
    // 13
    verify_data: Option<KcVerifyDataFn>,
    // 14
    verify_xml: Option<
        unsafe extern "C" fn(
            alias: *const c_char,
            flags: c_int,
            in_data: *const c_char,
            in_data_len: c_int,
            out_verify_info: *mut c_char,
            out_verify_info_len: *mut c_int,
        ) -> c_ulong,
    >,
    // 15
    kc_get_cert_from_xml: Option<
        unsafe extern "C" fn(
            in_xml: *const c_char,
            in_xml_len: c_int,
            in_sign_id: c_int,
            out_cert: *mut c_char,
            out_cert_len: *mut c_int,
        ) -> c_ulong,
    >,
    // 16: KC_getSigAlgFromXML
    kc_get_sig_alg_from_xml: *const c_void,
    // 17: unsigned long (*KC_GetLastError)(void)
    kc_get_last_error: Option<unsafe extern "C" fn() -> c_ulong>,
    // 18: unsigned long (*KC_GetLastErrorString)(char *errorString, int *bufSize)
    kc_get_last_error_string: Option<unsafe extern "C" fn(error_string: *mut c_char, buf_size: *mut c_int) -> c_ulong>,
    // 19: unsigned long (*KC_XMLFinalize)(void)
    kc_xml_finalize: Option<unsafe extern "C" fn() -> c_ulong>,
    // 20: void (*KC_Finalize)(void)
    kc_finalize: Option<unsafe extern "C" fn()>,
    // 21
    kc_tsa_set_url: *const c_void,
    // 22
    kc_get_time_from_sig: *const c_void,
    // 23
    kc_set_proxy: *const c_void,
    // 24
    kc_get_cert_from_cms: *const c_void,
    // 25
    sign_wsse: *const c_void,
    // 26
    zip_con_verify: *const c_void,
    // 27
    zip_con_sign: *const c_void,
    // 28
    kc_get_cert_from_zip_file: *const c_void,
}

/// Official signature: `int KC_DECL KC_GetFunctionList(stKCFunctionsType **KCfunc);`
type KcGetFunctionListFn = unsafe extern "C" fn(out: *mut *const KcFunctionList) -> c_int;

/// Runtime configuration for loading `libkalkancryptwr-64.so` and NCA RK trust/CRL stores.
#[derive(Debug, Clone)]
pub struct KalkanRuntimeConfig {
    pub library_path: PathBuf,
    pub ca_bundle_dir: Option<PathBuf>,
    pub crl_dir: Option<PathBuf>,
    pub ocsp_url: String,
    /// Explicitly allow `RevocationMode::DisabledForTests` (default `false`; requires
    /// `UNBATCH_KALKAN_ALLOW_DISABLED_REVOCATION=1` in worker environment).
    pub allow_disabled_revocation: bool,
}

impl Default for KalkanRuntimeConfig {
    fn default() -> Self {
        Self {
            library_path: PathBuf::from("libkalkancryptwr-64.so"),
            ca_bundle_dir: None,
            crl_dir: None,
            ocsp_url: "http://ocsp.pki.gov.kz".to_owned(),
            allow_disabled_revocation: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KalkanError {
    #[error("failed to load KalkanCrypt library: {message}")]
    LoadFailed {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    #[error("KalkanCrypt rejected signature ({code:?}): {reason}")]
    Rejected { code: KzRejectCode, reason: String },
    #[error("KalkanCrypt internal error: {0}")]
    Internal(String),
}

impl KalkanError {
    fn load_failed(message: impl Into<String>) -> Self {
        Self::LoadFailed { message: message.into(), source: None }
    }

    fn load_failed_with_source(
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::LoadFailed { message: message.into(), source: Some(Box::new(source)) }
    }
}

/// Active KalkanCrypt engine wrapping a loaded `libkalkancryptwr-64.so` instance.
///
/// Intentionally `!Send` and `!Sync` (contains raw pointer `*const KcFunctionList`);
/// MUST be created and driven exclusively on one dedicated OS thread.
///
/// Field drop order invariant: `KalkanEngine::drop` calls `KC_XMLFinalize`/`KC_Finalize` first,
/// then `_lib` unloads the shared library, and finally `_active_guard` releases `ENGINE_ACTIVE`.
pub struct KalkanEngine {
    _lib: Option<Library>,
    fns: *const KcFunctionList,
    config: KalkanRuntimeConfig,
    /// All indexed regular `.crl` files in `crl_dir` (supports simultaneous GOST + RSA + delta CRLs).
    crl_files: Vec<(PathBuf, SystemTime)>,
    last_crl_scan: Option<Instant>,
    /// Reusable FFI scratch buffers eliminating ~2.1 MiB/call allocation churn.
    scratch_out_data: Vec<u8>,
    scratch_out_info: Vec<u8>,
    scratch_out_cert: Vec<u8>,
    scratch_val_resp: Vec<u8>,
    #[cfg(test)]
    now_unix_override: Option<i64>,
    _active_guard: EngineActiveGuard,
}

impl KalkanEngine {
    /// Dynamically opens `libkalkancryptwr-64.so`, validates all required vtable slots,
    /// initializes KalkanCrypt, and loads local NCA RK root/intermediate certificates.
    pub fn load(config: KalkanRuntimeConfig) -> Result<Self, KalkanError> {
        let active_guard = EngineActiveGuard::acquire()?;
        Self::load_inner(config, active_guard)
    }

    fn load_inner(config: KalkanRuntimeConfig, active_guard: EngineActiveGuard) -> Result<Self, KalkanError> {
        // SAFETY: `Library::new` executes shared-object init routines (`dlopen`); the caller is
        // responsible for pointing `UNBATCH_KALKAN_LIB` at a trusted NCA RK `libkalkancryptwr-64.so`
        // binary built for the host platform ABI. The worker runs in an isolated process.
        let lib = unsafe { Library::new(&config.library_path) }.map_err(|e| {
            KalkanError::load_failed_with_source(format!("dlopen {}", config.library_path.display()), e)
        })?;

        let fns_ptr: *const KcFunctionList = {
            // SAFETY: `KC_GetFunctionList` matches the pinned NCA RK KalkanCrypt SDK 2.x C ABI
            // signature `int KC_GetFunctionList(stKCFunctionsType **KCfunc)` and the returned
            // symbol borrow does not outlive `lib`.
            let get_list: Symbol<'_, KcGetFunctionListFn> = unsafe { lib.get(b"KC_GetFunctionList\0") }
                .map_err(|e| KalkanError::load_failed_with_source("symbol KC_GetFunctionList missing", e))?;

            let mut ptr: *const KcFunctionList = std::ptr::null();
            // SAFETY: `&raw mut ptr` is a valid, aligned out-pointer for `KC_GetFunctionList`.
            let rc = unsafe { get_list(&raw mut ptr) };
            if rc != 0 || ptr.is_null() || !ptr.is_aligned() {
                return Err(KalkanError::load_failed(format!(
                    "KC_GetFunctionList returned invalid vtable (rc={rc}, null={}, aligned={})",
                    ptr.is_null(),
                    ptr.is_aligned()
                )));
            }

            // SAFETY: `KC_GetFunctionList` returned 0 with a non-null, properly aligned pointer to
            // the library's static, immutable `stKCFunctionsType` vtable (valid for the lifetime of `lib`).
            let vt = unsafe { &*ptr };
            Self::validate_and_init_vtable(vt)?;
            ptr
        };

        let mut engine = Self::from_initialized_parts(Some(lib), fns_ptr, config, active_guard);
        engine.load_ca_bundle()?;
        engine.refresh_crl_if_changed(true);
        Ok(engine)
    }

    fn validate_and_init_vtable(vt: &KcFunctionList) -> Result<(), KalkanError> {
        // Validate ALL essential vtable slots upfront (fail closed on ABI mismatch or partial vtable).
        let init_fn = vt.kc_init.ok_or_else(|| KalkanError::load_failed("KalkanCrypt vtable missing KC_Init"))?;
        if vt.kc_finalize.is_none()
            || vt.kc_xml_finalize.is_none()
            || vt.kc_get_last_error.is_none()
            || vt.kc_get_last_error_string.is_none()
            || vt.verify_data.is_none()
            || vt.verify_xml.is_none()
            || vt.kc_get_cert_from_xml.is_none()
            || vt.x509_validate_certificate.is_none()
            || vt.x509_certificate_get_info.is_none()
            || vt.x509_load_certificate_from_file.is_none()
        {
            return Err(KalkanError::load_failed(
                "KalkanCrypt vtable missing one or more required function slots (SDK ABI mismatch)",
            ));
        }
        // SAFETY: `KC_Init` takes no arguments and is guarded by `EngineActiveGuard` singleton exclusivity.
        let irc = unsafe { init_fn() };
        if irc != 0 {
            return Err(KalkanError::load_failed(format!("KC_Init returned rc=0x{irc:08x}")));
        }
        Ok(())
    }

    fn from_initialized_parts(
        lib: Option<Library>,
        fns: *const KcFunctionList,
        config: KalkanRuntimeConfig,
        active_guard: EngineActiveGuard,
    ) -> Self {
        Self {
            _lib: lib,
            fns,
            config,
            crl_files: Vec::new(),
            last_crl_scan: None,
            scratch_out_data: vec![0u8; MAX_DECODED_INPUT_BYTES],
            scratch_out_info: vec![0u8; OUT_META_BUF_BYTES],
            scratch_out_cert: vec![0u8; OUT_META_BUF_BYTES],
            scratch_val_resp: vec![0u8; OUT_META_BUF_BYTES],
            #[cfg(test)]
            now_unix_override: None,
            _active_guard: active_guard,
        }
    }

    fn vtable(&self) -> &KcFunctionList {
        // SAFETY: `self.fns` was validated non-null and aligned during construction, points to
        // static vtable storage inside `self._lib` (or `'static` mock vtable in unit tests), and
        // `self._lib` is dropped after `KalkanEngine::drop`.
        unsafe { &*self.fns }
    }

    fn now_unix_secs(&self) -> i64 {
        #[cfg(test)]
        if let Some(ts) = self.now_unix_override {
            return ts;
        }
        SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok()).unwrap_or(0)
    }

    pub fn crl_loaded(&self) -> bool {
        !self.crl_files.is_empty()
    }

    fn load_ca_bundle(&self) -> Result<(), KalkanError> {
        let Some(dir) = &self.config.ca_bundle_dir else {
            return Ok(());
        };
        let entries = std::fs::read_dir(dir)
            .map_err(|e| KalkanError::load_failed_with_source(format!("cannot read CA dir {}", dir.display()), e))?;
        let load_fn = self
            .vtable()
            .x509_load_certificate_from_file
            .ok_or_else(|| KalkanError::Internal("X509LoadCertificateFromFile missing".into()))?;

        let mut roots: Vec<PathBuf> = Vec::new();
        let mut intermediates: Vec<PathBuf> = Vec::new();

        for entry in entries.flatten() {
            let path = entry.path();
            // Use `std::fs::metadata(&path)` (NOT `DirEntry::metadata()`) so symlinks to regular files
            // (e.g., Kubernetes ConfigMap/Secret `..data/...` mounts or `/etc/ssl/certs`) are followed.
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            if !matches!(ext.as_str(), "cer" | "crt" | "der" | "pem") {
                continue;
            }
            if meta.len() > u64::try_from(MAX_CA_FILE_BYTES).unwrap_or(u64::MAX) {
                tracing::warn!(path = %path.display(), "skipping oversized CA certificate file");
                continue;
            }
            let Ok(raw_bytes) = std::fs::read(&path) else {
                tracing::warn!(path = %path.display(), "failed to read CA certificate file");
                continue;
            };
            match classify_x509_ca_role(&raw_bytes) {
                Ok(X509CaRole::Root) => roots.push(path),
                Ok(X509CaRole::Intermediate) => intermediates.push(path),
                Ok(X509CaRole::EndEntity) => {
                    tracing::warn!(path = %path.display(), "skipping non-CA end-entity certificate in ca_bundle_dir");
                }
                Err(reason) => {
                    tracing::warn!(path = %path.display(), reason, "skipping unparseable certificate in ca_bundle_dir");
                }
            }
        }
        roots.sort();
        intermediates.sort();

        // Always load Root CAs BEFORE Intermediate CAs so chain building succeeds reliably.
        let mut loaded_roots = 0usize;
        let mut loaded_intermediates = 0usize;
        for (is_root, cert_type, list) in [(true, KC_CERT_CA, &roots), (false, KC_CERT_INTERMEDIATE, &intermediates)] {
            for path in list {
                let c_path =
                    path_to_cstring(path).ok_or_else(|| KalkanError::Internal("invalid NUL in CA file path".into()))?;
                // SAFETY: Official signature is `X509LoadCertificateFromFile(char *certPath, int certType)`;
                // `c_path` is a valid NUL-terminated path string.
                let rc = unsafe { load_fn(c_path.as_ptr(), cert_type) };
                if rc == 0 {
                    if is_root {
                        loaded_roots += 1;
                    } else {
                        loaded_intermediates += 1;
                    }
                } else {
                    tracing::warn!(path = %path.display(), rc, "KalkanCrypt failed to load CA cert");
                }
            }
        }
        if loaded_roots == 0 {
            return Err(KalkanError::load_failed(format!(
                "zero Root CA certificates were successfully loaded from {} (intermediates_loaded={loaded_intermediates})",
                dir.display()
            )));
        }
        tracing::info!(
            loaded_roots,
            loaded_intermediates,
            dir = %dir.display(),
            "loaded NCA RK CA bundle"
        );
        Ok(())
    }

    /// Scans `crl_dir` for all regular `.crl` files (supporting simultaneous GOST + RSA + delta CRLs),
    /// ignoring `.tmp`/`.part` staging files and clearing deleted CRLs. Throttled unless `force`.
    pub fn refresh_crl_if_changed(&mut self, force: bool) {
        let Some(dir) = &self.config.crl_dir else {
            if self._lib.is_some() {
                self.crl_files.clear();
            }
            return;
        };
        if !force
            && let Some(prev) = self.last_crl_scan
            && prev.elapsed() < CRL_RESCAN_INTERVAL
        {
            return;
        }
        self.last_crl_scan = Some(Instant::now());

        let Ok(entries) = std::fs::read_dir(dir) else {
            tracing::warn!(dir = %dir.display(), "failed to read crl_dir; clearing cached CRL list");
            self.crl_files.clear();
            return;
        };

        let mut found: Vec<(PathBuf, SystemTime)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let lower = file_name.to_ascii_lowercase();
            if lower.ends_with(".tmp") || lower.ends_with(".part") || !lower.ends_with(".crl") {
                continue;
            }
            // Follow symlinks via `std::fs::metadata(&path)` so Kubernetes ConfigMap mounts
            // and atomic symlink-swapped CRL rotations are indexed cleanly.
            if let Ok(meta) = std::fs::metadata(&path)
                && meta.is_file()
                && let Ok(mtime) = meta.modified()
            {
                found.push((path, mtime));
            }
        }
        // Sort newest mtime first, breaking ties deterministically by path.
        found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        if found != self.crl_files {
            tracing::info!(count = found.len(), "updated offline CRL index");
            self.crl_files = found;
        }
    }

    fn last_error_code(&self) -> c_ulong {
        let Some(err_code_fn) = self.vtable().kc_get_last_error else {
            return 0;
        };
        // SAFETY: `KC_GetLastError` takes no arguments and reads error state on the engine thread.
        unsafe { err_code_fn() }
    }

    fn last_error_string(&self) -> String {
        let mut cap = 4096usize;
        if let Some(err_fn) = self.vtable().kc_get_last_error_string {
            for _ in 0..3 {
                let mut buf = vec![0u8; cap];
                let mut len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
                // SAFETY: `buf` is writable for `len` bytes and `&raw mut len` is a valid out-pointer.
                let rc = unsafe { err_fn(buf.as_mut_ptr().cast::<c_char>(), &raw mut len) };
                if rc == KCR_BUFFER_TOO_SMALL && cap < OUT_META_BUF_BYTES {
                    cap *= 4;
                    continue;
                }
                let msg = extract_c_string_checked(&buf, len);
                let trimmed = msg.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
                break;
            }
        }
        let code = self.last_error_code();
        if code != 0 { format!("KalkanCrypt error code 0x{code:08x}") } else { "unknown KalkanCrypt error".to_owned() }
    }

    fn cert_prop(&mut self, cert_pem_c: &CStr, prop_id: c_int) -> Option<String> {
        let get_info = self.vtable().x509_certificate_get_info?;
        let cert_len = c_int::try_from(cert_pem_c.to_bytes().len()).ok()?;
        let mut cap = self.scratch_out_info.len().max(OUT_META_BUF_BYTES);
        for _ in 0..3 {
            if self.scratch_out_info.len() < cap {
                self.scratch_out_info.resize(cap, 0);
            }
            self.scratch_out_info[..cap].fill(0);
            let mut out_len = c_int::try_from(cap).ok()?;
            // SAFETY: `cert_pem_c` is NUL-terminated with length `cert_len`; `scratch_out_info` is
            // writable for `out_len` bytes and `&raw mut out_len` is a valid out-pointer.
            let rc = unsafe {
                get_info(cert_pem_c.as_ptr(), cert_len, prop_id, self.scratch_out_info.as_mut_ptr(), &raw mut out_len)
            };
            if rc == KCR_BUFFER_TOO_SMALL && cap < MAX_RETRY_META_BUF_BYTES {
                cap = (cap * 2).min(MAX_RETRY_META_BUF_BYTES);
                continue;
            }
            if rc != 0 || out_len <= 0 {
                return None;
            }
            let text = extract_c_string_checked(&self.scratch_out_info[..cap], out_len);
            let trimmed = text.trim();
            return if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) };
        }
        None
    }

    fn run_validate_certificate(
        &mut self,
        cert_pem_c: &CStr,
        valid_type: c_int,
        c_path: &CStr,
        check_revocation: bool,
    ) -> Result<(), (KzRejectCode, String)> {
        let validate_fn = self
            .vtable()
            .x509_validate_certificate
            .ok_or_else(|| (KzRejectCode::RevocationCheckFailed, "X509ValidateCertificate missing".into()))?;
        let cert_len = c_int::try_from(cert_pem_c.to_bytes().len())
            .map_err(|_| (KzRejectCode::MalformedInput, "certificate exceeds c_int length".into()))?;

        let mut buf_cap = OUT_META_BUF_BYTES;
        for _ in 0..3 {
            if self.scratch_out_info.len() < buf_cap {
                self.scratch_out_info.resize(buf_cap, 0);
            }
            if self.scratch_val_resp.len() < buf_cap {
                self.scratch_val_resp.resize(buf_cap, 0);
            }
            self.scratch_out_info[..buf_cap].fill(0);
            self.scratch_val_resp[..buf_cap].fill(0);
            let mut info_len = c_int::try_from(buf_cap).unwrap_or(c_int::MAX);
            let mut resp_len = c_int::try_from(buf_cap).unwrap_or(c_int::MAX);
            // SAFETY: `cert_pem_c` and `c_path` are NUL-terminated; `scratch_out_info` and
            // `scratch_val_resp` are distinct writable buffers of `buf_cap` bytes matching `info_len`/`resp_len`.
            let rc = unsafe {
                validate_fn(
                    cert_pem_c.as_ptr(),
                    cert_len,
                    valid_type,
                    c_path.as_ptr(),
                    0,
                    self.scratch_out_info.as_mut_ptr().cast::<c_char>(),
                    &raw mut info_len,
                    0,
                    self.scratch_val_resp.as_mut_ptr().cast::<c_char>(),
                    &raw mut resp_len,
                )
            };
            if rc == KCR_BUFFER_TOO_SMALL && buf_cap < MAX_RETRY_META_BUF_BYTES {
                buf_cap = (buf_cap * 2).min(MAX_RETRY_META_BUF_BYTES);
                continue;
            }
            let out_info = extract_c_string_checked(&self.scratch_out_info[..buf_cap], info_len);

            if rc != 0 {
                let err_msg = self.last_error_string();
                let combined = if out_info.trim().is_empty() {
                    err_msg
                } else {
                    format!("{err_msg}; outInfo={}", out_info.trim())
                };
                let code = classify_revocation_error(&combined);
                return Err((code, combined));
            }

            // CRITICAL: Even when rc == 0, ALWAYS parse outInfo and fail closed
            // unless positive good/valid status is confirmed and no negative indicators exist.
            return parse_validate_out_info(&out_info, check_revocation);
        }

        Err((KzRejectCode::RevocationCheckFailed, "X509ValidateCertificate buffer too small after retries".into()))
    }

    /// Evaluates ALL indexed `.crl` files without returning early on the first `Ok(())`.
    /// This guarantees that a revocation published in a delta CRL (e.g. `nca_d_gost2022.crl`)
    /// is NEVER masked by an older base CRL (`nca_gost2022.crl`) returning `GOOD`.
    fn check_all_crls(&mut self, cert_pem_c: &CStr) -> Result<(), (KzRejectCode, String)> {
        if self.crl_files.is_empty() {
            return Err((KzRejectCode::RevocationCheckFailed, "no offline CRL file found in crl_dir".into()));
        }
        let crl_paths: Vec<PathBuf> = self.crl_files.iter().map(|(p, _)| p.clone()).collect();
        let mut any_passed = false;
        let mut last_err: Option<(KzRejectCode, String)> = None;
        for crl_path in &crl_paths {
            let Some(c_path) = path_to_cstring(crl_path) else {
                continue;
            };
            match self.run_validate_certificate(cert_pem_c, KC_USE_CRL, &c_path, true) {
                Ok(()) => {
                    any_passed = true;
                }
                // Never mask an explicit revocation from any base or delta CRL!
                Err((KzRejectCode::CertificateRevoked, reason)) => {
                    return Err((KzRejectCode::CertificateRevoked, reason));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if any_passed {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| (KzRejectCode::RevocationCheckFailed, "CRL validation failed".into())))
        }
    }

    fn validate_revocation(&mut self, cert_pem_c: &CStr, mode: RevocationMode) -> Result<bool, KalkanError> {
        if mode == RevocationMode::DisabledForTests && !self.config.allow_disabled_revocation {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::RevocationCheckFailed,
                reason:
                    "DisabledForTests revocation mode is forbidden unless UNBATCH_KALKAN_ALLOW_DISABLED_REVOCATION=1"
                        .into(),
            });
        }

        // Only scan crl_dir for CRL-using modes (skip in Ocsp / DisabledForTests).
        if matches!(mode, RevocationMode::OfflineCrl | RevocationMode::OcspWithCrlFallback) {
            self.refresh_crl_if_changed(false);
        }

        match mode {
            RevocationMode::Ocsp => {
                let c_url = CString::new(self.config.ocsp_url.as_str())
                    .map_err(|_| KalkanError::Internal("invalid NUL in OCSP URL".into()))?;
                self.run_validate_certificate(cert_pem_c, KC_USE_OCSP, &c_url, true)
                    .map_err(|(code, reason)| KalkanError::Rejected { code, reason })?;
                Ok(true)
            }
            RevocationMode::OfflineCrl => {
                self.check_all_crls(cert_pem_c).map_err(|(code, reason)| KalkanError::Rejected { code, reason })?;
                Ok(true)
            }
            RevocationMode::OcspWithCrlFallback => {
                let c_url = CString::new(self.config.ocsp_url.as_str())
                    .map_err(|_| KalkanError::Internal("invalid NUL in OCSP URL".into()))?;
                match self.run_validate_certificate(cert_pem_c, KC_USE_OCSP, &c_url, true) {
                    Ok(()) => Ok(true),
                    // Fall back to offline CRL ONLY on OCSP transport/network/timeout
                    // errors — NEVER on CertificateRevoked, CertificateExpired, or UntrustedChain!
                    Err((ocsp_code, ocsp_reason)) => {
                        if !is_ocsp_transport_error(ocsp_code, &ocsp_reason) {
                            return Err(KalkanError::Rejected { code: ocsp_code, reason: ocsp_reason });
                        }
                        if self.crl_files.is_empty() {
                            return Err(KalkanError::Rejected { code: ocsp_code, reason: ocsp_reason });
                        }
                        self.check_all_crls(cert_pem_c)
                            .map_err(|(code, reason)| KalkanError::Rejected { code, reason })?;
                        Ok(true)
                    }
                }
            }
            RevocationMode::DisabledForTests => {
                self.run_validate_certificate(cert_pem_c, KC_USE_NOTHING, c"", false)
                    .map_err(|(code, reason)| KalkanError::Rejected { code, reason })?;
                Ok(false)
            }
        }
    }

    pub fn verify_cms(
        &mut self,
        cms_base64: &str,
        expected_payload_b64: &str,
        policy: KzKeyUsagePolicy,
        revocation_mode: RevocationMode,
    ) -> Result<KzVerifiedCert, KalkanError> {
        let verify_fn =
            self.vtable().verify_data.ok_or_else(|| KalkanError::Internal("VerifyData symbol missing".into()))?;

        // Decode Base64 in Rust (handles line wraps & PEM cleanly) and canonicalize BER -> strict DER
        // BEFORE invoking C FFI.
        let raw_cms = decode_b64_flexible(cms_base64).map_err(|msg| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: format!("invalid cms_base64: {msg}"),
        })?;
        let expected_bytes = decode_b64_flexible(expected_payload_b64).map_err(|msg| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: format!("invalid expected_payload_b64: {msg}"),
        })?;

        let cms_der = ber_to_der(&raw_cms)?;
        let cms_meta = inspect_cms_signed_data(&cms_der)?;
        if cms_meta.signer_info_count != 1 {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: format!("multi-signer or empty CMS is not permitted (signers={})", cms_meta.signer_info_count),
            });
        }
        let is_detached = cms_meta.is_detached;

        let cms_len = c_int::try_from(cms_der.len()).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: "CMS exceeds c_int length".into(),
        })?;
        let expected_len = c_int::try_from(expected_bytes.len()).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: "expected payload exceeds c_int length".into(),
        })?;

        self.scratch_out_data.fill(0);
        self.scratch_out_info.fill(0);
        self.scratch_out_cert.fill(0);
        let mut out_data_len = OUT_DATA_BUF_CINT;
        let mut out_info_len = OUT_META_BUF_CINT;
        let mut out_cert_len = OUT_META_BUF_CINT;

        // Determine attached vs detached deterministically from parsed CMS `encapContentInfo`
        // (no attached -> detached fallback). Pass non-null `c""` for attached `in_data`.
        let flags = if is_detached { KC_SIGN_CMS | KC_IN_DER | KC_DETACHED_DATA } else { KC_SIGN_CMS | KC_IN_DER };
        let (in_data_ptr, in_data_len) =
            if is_detached { (expected_bytes.as_ptr().cast::<c_char>(), expected_len) } else { (c"".as_ptr(), 0) };
        let mut cms_buf = cms_der.clone();

        // SAFETY: `in_data_ptr` is non-null and valid for `in_data_len` bytes; `cms_buf` is mutable
        // and valid for `cms_len` bytes; `scratch_out_*` are distinct writable buffers matching their
        // `*_len` capacities (capped to OUT_DATA_BUF_CINT / OUT_META_BUF_CINT).
        let rc = unsafe {
            verify_fn(
                c"".as_ptr(),
                flags,
                in_data_ptr,
                in_data_len,
                cms_buf.as_mut_ptr(),
                cms_len,
                self.scratch_out_data.as_mut_ptr().cast::<c_char>(),
                &raw mut out_data_len,
                self.scratch_out_info.as_mut_ptr().cast::<c_char>(),
                &raw mut out_info_len,
                1,
                self.scratch_out_cert.as_mut_ptr().cast::<c_char>(),
                &raw mut out_cert_len,
            )
        };
        if rc != 0 {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: self.last_error_string(),
            });
        }

        let verify_info_str = extract_c_string_checked(&self.scratch_out_info[..OUT_META_BUF_BYTES], out_info_len);
        check_verify_info_ok(&verify_info_str)?;

        let cert_len_usize = usize::try_from(out_cert_len).unwrap_or(0);
        if out_cert_len <= 0 || cert_len_usize > OUT_META_BUF_BYTES {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: format!("KalkanCrypt VerifyData returned invalid out_cert_len={out_cert_len}"),
            });
        }

        let cert_pem = extract_c_string_checked(&self.scratch_out_cert[..OUT_META_BUF_BYTES], out_cert_len);
        if cert_pem.trim().is_empty() {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: "KalkanCrypt returned empty signer certificate".into(),
            });
        }
        let cert_pem_c = CString::new(cert_pem.as_str()).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::InvalidSignature,
            reason: "KalkanCrypt returned certificate with interior NUL".into(),
        })?;

        let payload_bytes = if is_detached {
            expected_bytes.clone()
        } else {
            let data_len_usize = usize::try_from(out_data_len).unwrap_or(0);
            if out_data_len <= 0 || data_len_usize > self.scratch_out_data.len() {
                return Err(KalkanError::Rejected {
                    code: KzRejectCode::PayloadMismatch,
                    reason: format!("attached CMS returned invalid out_data_len={out_data_len}"),
                });
            }
            self.scratch_out_data[..data_len_usize].to_vec()
        };

        // Defense-in-depth probe `inCertID = 2` on the unmutated canonical DER buffer.
        self.scratch_out_data.fill(0);
        self.scratch_out_info.fill(0);
        self.scratch_out_cert.fill(0);
        let mut probe_data_len = OUT_DATA_BUF_CINT;
        let mut probe_info_len = OUT_META_BUF_CINT;
        let mut probe_cert_len = OUT_META_BUF_CINT;
        let mut cms_probe = cms_der;
        // SAFETY: `in_data_ptr`, `cms_probe`, and all `scratch_out_*` buffers are distinct and valid
        // for their reported byte lengths.
        let probe_rc = unsafe {
            verify_fn(
                c"".as_ptr(),
                flags,
                in_data_ptr,
                in_data_len,
                cms_probe.as_mut_ptr(),
                cms_len,
                self.scratch_out_data.as_mut_ptr().cast::<c_char>(),
                &raw mut probe_data_len,
                self.scratch_out_info.as_mut_ptr().cast::<c_char>(),
                &raw mut probe_info_len,
                2,
                self.scratch_out_cert.as_mut_ptr().cast::<c_char>(),
                &raw mut probe_cert_len,
            )
        };
        if (probe_rc == 0 && probe_cert_len > 0) || probe_rc == KCR_BUFFER_TOO_SMALL {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: "multi-signer CMS is not permitted".into(),
            });
        }

        // Enforce constant-time payload match inside the worker itself.
        if !bool::from(payload_bytes.as_slice().ct_eq(expected_bytes.as_slice())) {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::PayloadMismatch,
                reason: "signed CMS payload does not match expected challenge".into(),
            });
        }

        let revocation_checked = self.validate_revocation(&cert_pem_c, revocation_mode)?;
        self.build_verified_cert(&cert_pem_c, revocation_checked, payload_bytes, policy)
    }

    pub fn verify_xml(
        &mut self,
        signed_xml: &str,
        policy: KzKeyUsagePolicy,
        revocation_mode: RevocationMode,
    ) -> Result<KzVerifiedCert, KalkanError> {
        // Validate single enveloped <ds:Signature> covering root BEFORE calling VerifyXML
        // to defend against XML Signature Wrapping (XSW) and XXE/DTD attacks.
        validate_enveloped_xml_structure(signed_xml)?;

        let vt = self.vtable();
        let verify_xml_fn = vt.verify_xml.ok_or_else(|| KalkanError::Internal("VerifyXML symbol missing".into()))?;
        let get_cert_fn =
            vt.kc_get_cert_from_xml.ok_or_else(|| KalkanError::Internal("KC_getCertFromXML symbol missing".into()))?;
        let xml_finalize_fn = vt.kc_xml_finalize;

        let xml_c = CString::new(signed_xml).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: "signed_xml contains interior NUL byte".into(),
        })?;
        let xml_len = c_int::try_from(xml_c.to_bytes().len()).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: "signed_xml exceeds c_int length".into(),
        })?;

        self.scratch_out_info.fill(0);
        self.scratch_out_cert.fill(0);
        let mut out_info_len = OUT_META_BUF_CINT;

        // Arm DropGuard immediately before calling `VerifyXML` so `KC_XMLFinalize` is called
        // on every exit path once XMLSec state is initialized, and never on pre-call validation errors.
        let _xml_guard = DropGuard::new(xml_finalize_fn, |fin| {
            if let Some(f) = fin {
                // SAFETY: `KC_XMLFinalize` takes no arguments, is documented idempotent in KalkanCrypt
                // SDK 2.x, and cleans up XMLSec state initialized by `VerifyXML`.
                unsafe {
                    let _ = f();
                }
            }
        });

        // SAFETY: `xml_c` is NUL-terminated with length `xml_len`; `scratch_out_info` is writable for `out_info_len` bytes.
        let rc = unsafe {
            verify_xml_fn(
                c"".as_ptr(),
                0,
                xml_c.as_ptr(),
                xml_len,
                self.scratch_out_info.as_mut_ptr().cast::<c_char>(),
                &raw mut out_info_len,
            )
        };
        if rc != 0 {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: self.last_error_string(),
            });
        }
        let verify_info_str = extract_c_string_checked(&self.scratch_out_info[..OUT_META_BUF_BYTES], out_info_len);
        check_verify_info_ok(&verify_info_str)?;

        // 1-based `inSignID = 1`.
        let mut out_cert_len = OUT_META_BUF_CINT;
        // SAFETY: `xml_c` is NUL-terminated with length `xml_len`; `scratch_out_cert` is writable for `out_cert_len` bytes.
        let crc = unsafe {
            get_cert_fn(
                xml_c.as_ptr(),
                xml_len,
                1,
                self.scratch_out_cert.as_mut_ptr().cast::<c_char>(),
                &raw mut out_cert_len,
            )
        };
        let cert_len_usize = usize::try_from(out_cert_len).unwrap_or(0);
        if crc != 0 || out_cert_len <= 0 || cert_len_usize > OUT_META_BUF_BYTES {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: self.last_error_string(),
            });
        }

        let cert_pem = extract_c_string_checked(&self.scratch_out_cert[..OUT_META_BUF_BYTES], out_cert_len);
        if cert_pem.trim().is_empty() {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidSignature,
                reason: "KalkanCrypt returned empty XML signer certificate".into(),
            });
        }
        let cert_pem_c = CString::new(cert_pem.as_str()).map_err(|_| KalkanError::Rejected {
            code: KzRejectCode::InvalidSignature,
            reason: "KalkanCrypt returned XML certificate with interior NUL".into(),
        })?;

        let revocation_checked = self.validate_revocation(&cert_pem_c, revocation_mode)?;
        self.build_verified_cert(&cert_pem_c, revocation_checked, signed_xml.as_bytes().to_vec(), policy)
    }

    fn build_verified_cert(
        &mut self,
        cert_pem_c: &CStr,
        revocation_checked: bool,
        payload_bytes: Vec<u8>,
        policy: KzKeyUsagePolicy,
    ) -> Result<KzVerifiedCert, KalkanError> {
        let subject_dn = self.cert_prop(cert_pem_c, KC_CERTPROP_SUBJECT_DN).unwrap_or_default();
        let issuer_cn = self
            .cert_prop(cert_pem_c, KC_CERTPROP_ISSUER_COMMONNAME)
            .map(|s| strip_prop_prefix(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "NCA RK".to_owned());
        let cert_serial =
            self.cert_prop(cert_pem_c, KC_CERTPROP_CERT_SN).map(|s| strip_prop_prefix(&s)).unwrap_or_default();
        let not_before = self
            .cert_prop(cert_pem_c, KC_CERTPROP_NOTBEFORE)
            .and_then(|s| parse_kalkan_timestamp(&s))
            .ok_or_else(|| KalkanError::Rejected {
                code: KzRejectCode::CertificateExpired,
                reason: "unable to parse certificate notBefore from KalkanCrypt".into(),
            })?;
        let not_after = self
            .cert_prop(cert_pem_c, KC_CERTPROP_NOTAFTER)
            .and_then(|s| parse_kalkan_timestamp(&s))
            .ok_or_else(|| KalkanError::Rejected {
                code: KzRejectCode::CertificateExpired,
                reason: "unable to parse certificate notAfter from KalkanCrypt".into(),
            })?;
        if not_before > not_after {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::CertificateExpired,
                reason: "KalkanCrypt certificate has inverted validity interval (notBefore > notAfter)".into(),
            });
        }
        // Worker-side defense-in-depth validity window check.
        let now = self.now_unix_secs();
        if now < not_before || now > not_after {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::CertificateExpired,
                reason: "certificate is expired or not yet valid".into(),
            });
        }

        let ku = self.cert_prop(cert_pem_c, KC_CERTPROP_KEY_USAGE).unwrap_or_default();
        let eku = self.cert_prop(cert_pem_c, KC_CERTPROP_EXT_KEY_USAGE).unwrap_or_default();
        let key_usage = classify_kalkan_key_usage(&ku, &eku);
        if !key_usage.satisfies(policy) {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidKeyUsage,
                reason: format!("KalkanCrypt certificate key usage {key_usage:?} rejected by policy {policy:?}"),
            });
        }

        let (iin, bin, full_name, org_name, has_conflict) = parse_subject_dn_fields(&subject_dn);
        if has_conflict {
            return Err(KalkanError::Rejected {
                code: KzRejectCode::InvalidIinBin,
                reason: "KalkanCrypt certificate Subject DN contains conflicting duplicate IIN/BIN".into(),
            });
        }
        let iin = iin.ok_or_else(|| KalkanError::Rejected {
            code: KzRejectCode::InvalidIinBin,
            reason: "KalkanCrypt certificate Subject DN does not contain IIN".into(),
        })?;

        Ok(KzVerifiedCert {
            iin,
            bin,
            full_name,
            org_name,
            cert_serial,
            issuer_cn,
            not_before,
            not_after,
            key_usage,
            revocation_checked,
            payload_bytes,
        })
    }
}

impl Drop for KalkanEngine {
    fn drop(&mut self) {
        let xml_fin = self.vtable().kc_xml_finalize;
        let fin = self.vtable().kc_finalize;
        if let Some(xml_fin) = xml_fin {
            // SAFETY: `self._lib` (if loaded) is still alive during `Drop::drop`, `KC_XMLFinalize`
            // takes no arguments and is idempotent when called after `VerifyXML` or without XML init.
            unsafe {
                let _ = xml_fin();
            }
        }
        if let Some(fin) = fin {
            // SAFETY: `self._lib` (if loaded) is still alive during `Drop::drop`, and `KC_Finalize`
            // tears down global KalkanCrypt state before `_lib` is dropped and `_active_guard`
            // releases `ENGINE_ACTIVE`.
            unsafe {
                fin();
            }
        }
    }
}

// ── Minimal pure-Rust BER->DER, CMS & X.509 CA Inspector ────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CmsInspection {
    is_detached: bool,
    signer_info_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum X509CaRole {
    Root,
    Intermediate,
    EndEntity,
}

#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, KalkanError> {
    let malformed = |msg: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: msg.into() };
    let &tag = input.first().ok_or_else(|| malformed("unexpected EOF reading DER tag"))?;
    let &len_byte = input.get(1).ok_or_else(|| malformed("unexpected EOF reading DER length"))?;
    if tag == 0x00 || (tag & 0x1F) == 0x1F {
        return Err(malformed("unsupported or invalid DER tag"));
    }
    let (len, content_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return Err(malformed("invalid DER length octet count"));
        }
        let start = 2 + num_octets;
        let len_bytes = input.get(2..start).ok_or_else(|| malformed("truncated DER length"))?;
        if len_bytes[0] == 0 {
            return Err(malformed("non-minimal DER length encoding"));
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(malformed("non-minimal DER short length"));
        }
        (len, start)
    };
    let end = content_start.checked_add(len).ok_or_else(|| malformed("DER length overflow"))?;
    if end > input.len() {
        return Err(malformed("DER element exceeds buffer bounds"));
    }
    Ok(DerTlv { tag, raw: &input[..end], value: &input[content_start..end], rest: &input[end..] })
}

fn decode_oid(bytes: &[u8]) -> Result<String, KalkanError> {
    let malformed = |msg: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: msg.into() };
    let (&first, rest) = bytes.split_first().ok_or_else(|| malformed("empty ASN.1 OID"))?;
    let (arc0, arc1) = if first < 40 {
        (0u32, u32::from(first))
    } else if first < 80 {
        (1u32, u32::from(first - 40))
    } else {
        (2u32, u32::from(first - 80))
    };
    let mut out = format!("{arc0}.{arc1}");
    let mut acc: u64 = 0;
    let mut in_arc = false;
    for &b in rest {
        if !in_arc && b == 0x80 {
            return Err(malformed("non-minimal OID subidentifier"));
        }
        in_arc = true;
        acc = acc
            .checked_shl(7)
            .and_then(|v| v.checked_add(u64::from(b & 0x7f)))
            .ok_or_else(|| malformed("OID subidentifier overflow"))?;
        if (b & 0x80) == 0 {
            out.push('.');
            out.push_str(&acc.to_string());
            acc = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err(malformed("truncated ASN.1 OID"));
    }
    Ok(out)
}

fn encode_der_tlv(tag: u8, value: &[u8], out: &mut Vec<u8>) -> Result<(), KalkanError> {
    let malformed = |msg: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: msg.into() };
    let len = value.len();
    let header_len = if len < 0x80 {
        2
    } else if len <= 0xff {
        3
    } else if len <= 0xffff {
        4
    } else if len <= 0xff_ffff {
        5
    } else {
        6
    };
    if out.len().saturating_add(header_len).saturating_add(len) > MAX_DECODED_INPUT_BYTES {
        return Err(malformed("canonical DER output exceeds 2 MiB limit"));
    }
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| malformed("DER length overflow"))?);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).map_err(|_| malformed("DER length overflow"))?);
    } else if len <= 0xffff {
        let len16 = u16::try_from(len).map_err(|_| malformed("DER length overflow"))?;
        out.push(0x82);
        out.extend_from_slice(&len16.to_be_bytes());
    } else if len <= 0xff_ffff {
        let len32 = u32::try_from(len).map_err(|_| malformed("DER length overflow"))?;
        let be = len32.to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&be[1..4]);
    } else {
        let len32 = u32::try_from(len).map_err(|_| malformed("DER element too large"))?;
        out.push(0x84);
        out.extend_from_slice(&len32.to_be_bytes());
    }
    out.extend_from_slice(value);
    Ok(())
}

/// Strictly canonicalizes a single top-level BER/DER ASN.1 element into canonical DER iteratively
/// (bounded depth <= 32, bounded size <= 2 MiB, zero recursion).
pub(crate) fn ber_to_der(input: &[u8]) -> Result<Vec<u8>, KalkanError> {
    let malformed = |msg: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: msg.into() };
    if input.is_empty() || input.len() > MAX_DECODED_INPUT_BYTES {
        return Err(malformed("ASN.1 input is empty or exceeds 2 MiB limit"));
    }

    enum FrameKind {
        Constructed { tag: u8, definite_end: Option<usize> },
        OctetString { definite_end: Option<usize> },
    }
    struct BerFrame {
        kind: FrameKind,
        buf: Vec<u8>,
    }

    let mut stack: Vec<BerFrame> = Vec::with_capacity(16);
    let mut pos = 0usize;
    let mut root_result: Option<Vec<u8>> = None;

    loop {
        while let Some(top) = stack.last() {
            let finished = match top.kind {
                FrameKind::Constructed { definite_end: Some(end), .. }
                | FrameKind::OctetString { definite_end: Some(end) } => {
                    if pos > end {
                        return Err(malformed("ASN.1 child exceeds parent length"));
                    }
                    pos == end
                }
                FrameKind::Constructed { definite_end: None, .. } | FrameKind::OctetString { definite_end: None } => {
                    if pos + 2 <= input.len() && input[pos] == 0x00 && input[pos + 1] == 0x00 {
                        pos += 2;
                        true
                    } else if pos >= input.len() {
                        return Err(malformed("unterminated indefinite-length ASN.1 element"));
                    } else {
                        false
                    }
                }
            };
            if !finished {
                break;
            }
            let Some(frame) = stack.pop() else {
                return Err(malformed("ASN.1 frame stack underflow"));
            };
            match frame.kind {
                FrameKind::Constructed { tag, .. } => {
                    if let Some(parent) = stack.last_mut() {
                        encode_der_tlv(tag, &frame.buf, &mut parent.buf)?;
                    } else {
                        let mut root = Vec::with_capacity(frame.buf.len() + 6);
                        encode_der_tlv(tag, &frame.buf, &mut root)?;
                        root_result = Some(root);
                    }
                }
                FrameKind::OctetString { .. } => match stack.last_mut() {
                    Some(parent) if matches!(parent.kind, FrameKind::OctetString { .. }) => {
                        if parent.buf.len().saturating_add(frame.buf.len()) > MAX_DECODED_INPUT_BYTES {
                            return Err(malformed("constructed OCTET STRING exceeds 2 MiB limit"));
                        }
                        parent.buf.extend_from_slice(&frame.buf);
                    }
                    Some(parent) => encode_der_tlv(TAG_OCTET_STRING, &frame.buf, &mut parent.buf)?,
                    None => {
                        let mut root = Vec::with_capacity(frame.buf.len() + 6);
                        encode_der_tlv(TAG_OCTET_STRING, &frame.buf, &mut root)?;
                        root_result = Some(root);
                    }
                },
            }
        }

        if let Some(root) = root_result {
            if pos != input.len() {
                return Err(malformed("trailing bytes after top-level ASN.1 element"));
            }
            return Ok(root);
        }

        let &tag = input.get(pos).ok_or_else(|| malformed("unexpected EOF reading ASN.1 tag"))?;
        let &len_byte = input.get(pos + 1).ok_or_else(|| malformed("unexpected EOF reading ASN.1 length"))?;
        if tag == 0x00 || (tag & 0x1F) == 0x1F {
            return Err(malformed("unsupported or invalid ASN.1 tag"));
        }
        let is_constructed = (tag & 0x20) != 0;
        let in_octet_parent = matches!(stack.last(), Some(BerFrame { kind: FrameKind::OctetString { .. }, .. }));
        if in_octet_parent && tag != TAG_OCTET_STRING && tag != TAG_CONSTRUCTED_OCTET_STRING {
            return Err(malformed("invalid child tag inside constructed OCTET STRING"));
        }

        let parent_limit = stack
            .iter()
            .rev()
            .find_map(|f| match f.kind {
                FrameKind::Constructed { definite_end, .. } | FrameKind::OctetString { definite_end } => definite_end,
            })
            .unwrap_or(input.len());

        let (definite_end, content_start) = if len_byte == 0x80 {
            if !is_constructed {
                return Err(malformed("indefinite length forbidden on primitive ASN.1 tag"));
            }
            (None, pos + 2)
        } else if (len_byte & 0x80) == 0 {
            let len = usize::from(len_byte);
            let start = pos + 2;
            let end = start.checked_add(len).ok_or_else(|| malformed("ASN.1 length overflow"))?;
            if end > parent_limit || end > input.len() {
                return Err(malformed("ASN.1 length exceeds bounds"));
            }
            (Some(end), start)
        } else {
            let num_octets = usize::from(len_byte & 0x7f);
            if num_octets == 0 || num_octets > 4 {
                return Err(malformed("invalid ASN.1 long-form length octet count"));
            }
            let start = pos + 2 + num_octets;
            let len_bytes = input.get(pos + 2..start).ok_or_else(|| malformed("truncated ASN.1 length"))?;
            let mut len = 0usize;
            for &b in len_bytes {
                len = (len << 8) | usize::from(b);
            }
            if len > MAX_DECODED_INPUT_BYTES {
                return Err(malformed("ASN.1 element exceeds 2 MiB limit"));
            }
            let end = start.checked_add(len).ok_or_else(|| malformed("ASN.1 length overflow"))?;
            if end > parent_limit || end > input.len() {
                return Err(malformed("ASN.1 length exceeds bounds"));
            }
            (Some(end), start)
        };

        pos = content_start;

        if is_constructed {
            if stack.len() >= MAX_BER_DEPTH {
                return Err(malformed("ASN.1 nesting depth exceeds maximum limit"));
            }
            let kind = if tag == TAG_CONSTRUCTED_OCTET_STRING {
                FrameKind::OctetString { definite_end }
            } else {
                FrameKind::Constructed { tag, definite_end }
            };
            stack.push(BerFrame { kind, buf: Vec::new() });
        } else {
            let end = definite_end.ok_or_else(|| malformed("primitive TLV missing definite length"))?;
            let val = &input[pos..end];
            pos = end;
            match stack.last_mut() {
                Some(parent) if matches!(parent.kind, FrameKind::OctetString { .. }) => {
                    if parent.buf.len().saturating_add(val.len()) > MAX_DECODED_INPUT_BYTES {
                        return Err(malformed("constructed OCTET STRING exceeds 2 MiB limit"));
                    }
                    parent.buf.extend_from_slice(val);
                }
                Some(parent) => encode_der_tlv(tag, val, &mut parent.buf)?,
                None => {
                    let mut root = Vec::with_capacity(val.len() + 6);
                    encode_der_tlv(tag, val, &mut root)?;
                    root_result = Some(root);
                }
            }
        }
    }
}

/// Inspects a canonical DER CMS `ContentInfo` (`SignedData`) to determine attached vs detached
/// mode and enforce `signerInfos.len() == 1` BEFORE invoking `VerifyData`.
fn inspect_cms_signed_data(der: &[u8]) -> Result<CmsInspection, KalkanError> {
    let malformed = |msg: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: msg.into() };
    let content_info = read_der_tlv(der)?;
    if content_info.tag != TAG_SEQUENCE || !content_info.rest.is_empty() {
        return Err(malformed("CMS ContentInfo must be a single DER SEQUENCE"));
    }
    let content_type = read_der_tlv(content_info.value)?;
    if content_type.tag != TAG_OID || decode_oid(content_type.value)? != OID_SIGNED_DATA {
        return Err(malformed("CMS ContentInfo is not SignedData (1.2.840.113549.1.7.2)"));
    }
    let content_wrapper = read_der_tlv(content_type.rest)?;
    if content_wrapper.tag != 0xA0 || !content_wrapper.rest.is_empty() {
        return Err(malformed("CMS SignedData missing [0] EXPLICIT content"));
    }
    let signed_data = read_der_tlv(content_wrapper.value)?;
    if signed_data.tag != TAG_SEQUENCE || !signed_data.rest.is_empty() {
        return Err(malformed("CMS SignedData body must be a DER SEQUENCE"));
    }

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certs?, [1] crls?, signerInfos }
    let version = read_der_tlv(signed_data.value)?;
    if version.tag != TAG_INTEGER {
        return Err(malformed("CMS SignedData missing version INTEGER"));
    }
    let digest_algs = read_der_tlv(version.rest)?;
    if digest_algs.tag != TAG_SET {
        return Err(malformed("CMS SignedData missing digestAlgorithms SET"));
    }
    let encap = read_der_tlv(digest_algs.rest)?;
    if encap.tag != TAG_SEQUENCE {
        return Err(malformed("CMS SignedData missing encapContentInfo SEQUENCE"));
    }
    let econtent_type = read_der_tlv(encap.value)?;
    if econtent_type.tag != TAG_OID {
        return Err(malformed("CMS encapContentInfo missing eContentType OID"));
    }
    let is_detached = if econtent_type.rest.is_empty() {
        true
    } else {
        let econtent_tag = read_der_tlv(econtent_type.rest)?;
        if econtent_tag.tag != 0xA0 || !econtent_tag.rest.is_empty() {
            return Err(malformed("CMS encapContentInfo has unexpected eContent tag"));
        }
        false
    };

    let mut cur = encap.rest;
    // Skip optional [0] certificates and [1] crls
    if !cur.is_empty() {
        let next = read_der_tlv(cur)?;
        if next.tag == 0xA0 {
            cur = next.rest;
        }
    }
    if !cur.is_empty() {
        let next = read_der_tlv(cur)?;
        if next.tag == 0xA1 {
            cur = next.rest;
        }
    }
    let signer_infos_set = read_der_tlv(cur)?;
    if signer_infos_set.tag != TAG_SET || !signer_infos_set.rest.is_empty() {
        return Err(malformed("CMS SignedData missing signerInfos SET"));
    }
    let mut signer_cur = signer_infos_set.value;
    let mut signer_info_count = 0usize;
    while !signer_cur.is_empty() {
        let si = read_der_tlv(signer_cur)?;
        if si.tag != TAG_SEQUENCE {
            return Err(malformed("CMS SignerInfo entry must be a DER SEQUENCE"));
        }
        signer_info_count += 1;
        signer_cur = si.rest;
    }

    Ok(CmsInspection { is_detached, signer_info_count })
}

/// Classifies an X.509 certificate (raw DER or PEM) as Root CA, Intermediate CA, or End-Entity
/// by inspecting its ASN.1 `TBSCertificate` (`BasicConstraints.cA` and `issuer == subject`),
/// NEVER by filename conventions.
pub(crate) fn classify_x509_ca_role(raw_file: &[u8]) -> Result<X509CaRole, &'static str> {
    let der_owned: Vec<u8>;
    let der_bytes: &[u8] = if let Ok(text) = std::str::from_utf8(raw_file)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut b64 = String::new();
        let mut in_block = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                in_block = true;
                continue;
            }
            if trimmed == "-----END CERTIFICATE-----" {
                break;
            }
            if in_block {
                b64.push_str(trimmed);
            }
        }
        if b64.is_empty() {
            return Err("empty PEM certificate block");
        }
        der_owned = BASE64_STD.decode(b64.as_bytes()).map_err(|_| "invalid PEM base64")?;
        &der_owned
    } else {
        raw_file
    };

    let cert = read_der_tlv(der_bytes).map_err(|_| "invalid outer certificate DER")?;
    if cert.tag != TAG_SEQUENCE || !cert.rest.is_empty() {
        return Err("certificate must be a single DER SEQUENCE");
    }
    let tbs = read_der_tlv(cert.value).map_err(|_| "invalid TBSCertificate")?;
    if tbs.tag != TAG_SEQUENCE {
        return Err("TBSCertificate must be a DER SEQUENCE");
    }

    let mut cur = tbs.value;
    let first = read_der_tlv(cur).map_err(|_| "truncated TBSCertificate")?;
    let mut is_v3 = false;
    let serial = if first.tag == 0xA0 {
        // Explicit version: INTEGER 2 means X.509 v3.
        let ver = read_der_tlv(first.value).map_err(|_| "invalid X.509 version")?;
        is_v3 = ver.tag == TAG_INTEGER && ver.value == [2];
        read_der_tlv(first.rest).map_err(|_| "missing serialNumber")?
    } else {
        first
    };
    if serial.tag != TAG_INTEGER {
        return Err("invalid serialNumber");
    }
    let sig_alg = read_der_tlv(serial.rest).map_err(|_| "missing signature algorithm")?;
    let issuer = read_der_tlv(sig_alg.rest).map_err(|_| "missing issuer Name")?;
    if issuer.tag != TAG_SEQUENCE {
        return Err("issuer must be a DER SEQUENCE");
    }
    let validity = read_der_tlv(issuer.rest).map_err(|_| "missing validity")?;
    let subject = read_der_tlv(validity.rest).map_err(|_| "missing subject Name")?;
    if subject.tag != TAG_SEQUENCE {
        return Err("subject must be a DER SEQUENCE");
    }
    let spki = read_der_tlv(subject.rest).map_err(|_| "missing subjectPublicKeyInfo")?;
    cur = spki.rest;

    let mut basic_constraints_ca: Option<bool> = None;
    while !cur.is_empty() {
        let field = read_der_tlv(cur).map_err(|_| "invalid trailing TBSCertificate field")?;
        cur = field.rest;
        if field.tag == 0xA3 {
            let exts_seq = read_der_tlv(field.value).map_err(|_| "invalid extensions wrapper")?;
            if exts_seq.tag != TAG_SEQUENCE {
                return Err("extensions must be a DER SEQUENCE");
            }
            let mut ext_cur = exts_seq.value;
            while !ext_cur.is_empty() {
                let ext = read_der_tlv(ext_cur).map_err(|_| "invalid Extension")?;
                ext_cur = ext.rest;
                if ext.tag != TAG_SEQUENCE {
                    continue;
                }
                let oid_tlv = read_der_tlv(ext.value).map_err(|_| "invalid Extension OID")?;
                if oid_tlv.tag != TAG_OID {
                    continue;
                }
                let Ok(oid) = decode_oid(oid_tlv.value) else {
                    continue;
                };
                if oid == OID_BASIC_CONSTRAINTS {
                    let mut after_oid = oid_tlv.rest;
                    let next = read_der_tlv(after_oid).map_err(|_| "truncated BasicConstraints ext")?;
                    let extn_val = if next.tag == TAG_BOOLEAN {
                        after_oid = next.rest;
                        read_der_tlv(after_oid).map_err(|_| "missing BasicConstraints extnValue")?
                    } else {
                        next
                    };
                    if extn_val.tag != TAG_OCTET_STRING {
                        return Err("BasicConstraints extnValue must be OCTET STRING");
                    }
                    let bc_seq = read_der_tlv(extn_val.value).map_err(|_| "invalid BasicConstraints SEQUENCE")?;
                    if bc_seq.tag != TAG_SEQUENCE {
                        return Err("BasicConstraints must be SEQUENCE");
                    }
                    if bc_seq.value.is_empty() {
                        basic_constraints_ca = Some(false);
                    } else {
                        let first_bc = read_der_tlv(bc_seq.value).map_err(|_| "invalid BasicConstraints field")?;
                        if first_bc.tag == TAG_BOOLEAN {
                            basic_constraints_ca = Some(first_bc.value.first().is_some_and(|&b| b != 0));
                        } else {
                            basic_constraints_ca = Some(false);
                        }
                    }
                }
            }
        }
    }

    let is_self_signed = issuer.raw == subject.raw;
    let is_ca = match basic_constraints_ca {
        Some(ca) => ca,
        // Legacy X.509 v1 root certificates have no extensions; only treat self-signed v1 as CA.
        None => !is_v3 && is_self_signed,
    };
    if !is_ca {
        return Ok(X509CaRole::EndEntity);
    }
    if is_self_signed { Ok(X509CaRole::Root) } else { Ok(X509CaRole::Intermediate) }
}

// ── Utilities ───────────────────────────────────────────────────────────────

#[cfg(unix)]
fn path_to_cstring(path: &std::path::Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

#[cfg(not(unix))]
fn path_to_cstring(path: &std::path::Path) -> Option<CString> {
    CString::new(path.to_string_lossy().as_bytes()).ok()
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.len() > 3 * 1024 * 1024 {
        return Err("base64 input exceeds 3 MiB limit");
    }
    let mut clean = String::with_capacity(input.len().min(3 * 1024 * 1024));
    for line in input.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----BEGIN ") || t.starts_with("-----END ") {
            continue;
        }
        for ch in t.chars() {
            if !ch.is_ascii_whitespace() {
                clean.push(ch);
            }
        }
    }
    if clean.is_empty() {
        return Err("empty base64 input");
    }
    let decoded = BASE64_STD.decode(clean.as_bytes()).map_err(|_| "invalid base64 encoding")?;
    if decoded.is_empty() || decoded.len() > MAX_DECODED_INPUT_BYTES {
        return Err("decoded bytes empty or exceed 2 MiB limit");
    }
    Ok(decoded)
}

fn extract_c_string_checked(buf: &[u8], reported_len: c_int) -> String {
    let Ok(used) = usize::try_from(reported_len) else {
        return String::new();
    };
    if used == 0 {
        return String::new();
    }
    let slice = &buf[..used.min(buf.len())];
    CStr::from_bytes_until_nul(slice)
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_else(|_| String::from_utf8_lossy(slice).trim_end_matches('\0').to_owned())
}

fn check_verify_info_ok(out_info: &str) -> Result<(), KalkanError> {
    let lower = out_info.to_lowercase();
    if lower.contains("invalid")
        || lower.contains("failed")
        || lower.contains("error")
        || lower.contains("неверн")
        || lower.contains("ошибк")
    {
        return Err(KalkanError::Rejected {
            code: KzRejectCode::InvalidSignature,
            reason: format!("KalkanCrypt verification info reported failure: {}", out_info.trim()),
        });
    }
    Ok(())
}

fn is_allowed_xmldsig_transform(alg: &str) -> bool {
    matches!(
        alg,
        XMLDSIG_ENVELOPED_TRANSFORM
            | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
            | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
            | "http://www.w3.org/2001/10/xml-exc-c14n#"
            | "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
            | "http://www.w3.org/2006/12/xml-c14n11"
            | "http://www.w3.org/2006/12/xml-c14n11#WithComments"
    )
}

fn node_has_id_attr(node: roxmltree::Node<'_, '_>, target_id: &str) -> bool {
    node.attributes().any(|a| matches!(a.name(), "Id" | "ID" | "id") && a.value() == target_id)
}

fn exact_one<T>(mut iter: impl Iterator<Item = T>) -> Option<T> {
    let first = iter.next()?;
    if iter.next().is_some() { None } else { Some(first) }
}

/// Validates that `signed_xml` has NO DTD, exactly one `<ds:Signature>` as a direct child of
/// the root element, a single `<ds:Reference>` covering the root (`URI=""` or unique `#<root-id>`),
/// and strictly `enveloped-signature` (+ optional standard C14N) transforms (defends against XSW /
/// Duplicate-ID / XPath-filter attacks).
pub(crate) fn validate_enveloped_xml_structure(signed_xml: &str) -> Result<(), KalkanError> {
    let malformed = |reason: &str| KalkanError::Rejected { code: KzRejectCode::MalformedInput, reason: reason.into() };
    if signed_xml.trim().is_empty() || signed_xml.len() > MAX_DECODED_INPUT_BYTES {
        return Err(malformed("signed_xml is empty or exceeds 2 MiB limit"));
    }
    let opts = roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(signed_xml, opts)
        .map_err(|e| malformed(&format!("invalid XML document: {e}")))?;

    let root = doc.root_element();
    let Some(sig) = exact_one(doc.descendants().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Signature"
    })) else {
        return Err(malformed("XML must contain exactly 1 XMLDSig <Signature> element"));
    };
    if sig.parent() != Some(root) {
        return Err(malformed("XMLDSig <Signature> must be a direct child of the document root element"));
    }

    let Some(signed_info) = exact_one(sig.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "SignedInfo"
    })) else {
        return Err(malformed("XMLDSig <Signature> must contain exactly 1 <SignedInfo>"));
    };
    let Some(reference) = exact_one(signed_info.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Reference"
    })) else {
        return Err(malformed("XMLDSig <SignedInfo> must contain exactly 1 <Reference> covering the root"));
    };
    // Absent `URI` attribute means externally-supplied context, NOT root enveloped document.
    let Some(uri) = reference.attribute("URI") else {
        return Err(malformed("XMLDSig <Reference> missing required URI attribute"));
    };
    if !uri.is_empty() {
        let Some(target_id) = uri.strip_prefix('#').filter(|id| !id.is_empty()) else {
            return Err(malformed("XMLDSig <Reference URI> does not cover the root document element"));
        };
        if !node_has_id_attr(root, target_id) {
            return Err(malformed("XMLDSig <Reference URI> does not cover the root document element"));
        }
        if doc.descendants().any(|n| n.is_element() && n != root && node_has_id_attr(n, target_id)) {
            return Err(malformed("XMLDSig duplicate element ID detected for <Reference URI>"));
        }
    }

    let Some(transforms_elem) = exact_one(reference.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Transforms"
    })) else {
        return Err(malformed("XMLDSig <Reference> must contain exactly 1 <Transforms> element"));
    };
    let mut has_enveloped_transform = false;
    for child in transforms_elem.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace() != Some(XMLDSIG_NS) || child.tag_name().name() != "Transform" {
            return Err(malformed("XMLDSig <Transforms> contains unexpected child element"));
        }
        let Some(alg) = child.attribute("Algorithm") else {
            return Err(malformed("XMLDSig <Transform> missing Algorithm attribute"));
        };
        if !is_allowed_xmldsig_transform(alg) {
            return Err(malformed(
                "XMLDSig <Transform> uses disallowed algorithm (only enveloped-signature and C14N are permitted)",
            ));
        }
        if alg == XMLDSIG_ENVELOPED_TRANSFORM {
            has_enveloped_transform = true;
        }
    }
    if !has_enveloped_transform {
        return Err(malformed("XMLDSig <Reference> missing enveloped-signature transform"));
    }
    Ok(())
}

/// Parses `X509ValidateCertificate`'s `outInfo` text even when `rc == 0`.
pub(crate) fn parse_validate_out_info(out_info: &str, check_revocation: bool) -> Result<(), (KzRejectCode, String)> {
    let trimmed = out_info.trim();
    let lower = trimmed.to_lowercase();

    if lower.contains("revok") || lower.contains("отозв") || lower.contains("suspend") || lower.contains("приостанов")
    {
        return Err((KzRejectCode::CertificateRevoked, trimmed.to_owned()));
    }
    if lower.contains("expir") || lower.contains("not yet valid") || lower.contains("истек") {
        return Err((KzRejectCode::CertificateExpired, trimmed.to_owned()));
    }
    if lower.contains("untrusted")
        || lower.contains("not trusted")
        || lower.contains("unable to get local issuer")
        || lower.contains("self signed")
        || lower.contains("chain error")
        || lower.contains("цепочк")
    {
        return Err((KzRejectCode::UntrustedChain, trimmed.to_owned()));
    }
    if lower.contains("invalid")
        || lower.contains("not valid")
        || lower.contains("not good")
        || lower.contains("недействител")
        || lower.contains("не действител")
        || lower.contains("status: unknown")
        || lower.contains("status=unknown")
        || lower.contains("unknown status")
        || lower.contains("ocsp error")
        || lower.contains("crl error")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("connection")
        || lower.contains("failed")
        || lower.contains("error")
        || lower.contains("неизвест")
        || lower.contains("ошибк")
    {
        return Err((KzRejectCode::RevocationCheckFailed, trimmed.to_owned()));
    }

    if check_revocation {
        // Match positive status on Unicode word boundaries so negated words ("invalid", "недействителен")
        // can NEVER substring-match "valid" or "действителен".
        let has_positive = lower
            .split(|c: char| !c.is_alphanumeric())
            .any(|tok| matches!(tok, "good" | "valid" | "ok" | "действителен" | "успешно"));
        if !has_positive {
            return Err((
                KzRejectCode::RevocationCheckFailed,
                if trimmed.is_empty() {
                    "X509ValidateCertificate returned empty outInfo without positive revocation confirmation".into()
                } else {
                    format!("X509ValidateCertificate outInfo lacked positive status confirmation: {trimmed}")
                },
            ));
        }
    }
    Ok(())
}

/// Returns `true` ONLY when an OCSP error is a transient transport/network/timeout failure
/// that may safely fall back to offline CRL (NEVER for REVOKED/SUSPENDED/EXPIRED/UNTRUSTED/UNKNOWN!).
pub(crate) fn is_ocsp_transport_error(code: KzRejectCode, reason: &str) -> bool {
    if matches!(
        code,
        KzRejectCode::CertificateRevoked
            | KzRejectCode::CertificateExpired
            | KzRejectCode::UntrustedChain
            | KzRejectCode::InvalidSignature
            | KzRejectCode::InvalidKeyUsage
            | KzRejectCode::MalformedInput
    ) {
        return false;
    }
    // Unicode lowercase (important for Cyrillic messages like "ОТОЗВАН" / "ПРИОСТАНОВЛЕН"!).
    let lower = reason.to_lowercase();
    if lower.contains("revok")
        || lower.contains("отозв")
        || lower.contains("suspend")
        || lower.contains("приостанов")
        || lower.contains("expir")
        || lower.contains("истек")
        || lower.contains("not yet valid")
        || lower.contains("untrusted")
        || lower.contains("not trusted")
        || lower.contains("self signed")
        || lower.contains("chain error")
        || lower.contains("цепочк")
        || lower.contains("unknown")
        || lower.contains("неизвест")
    {
        return false;
    }
    // Do NOT match bare "http" (which appears in OCSP responder URLs like `http://ocsp.pki.gov.kz`).
    lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("connect")
        || lower.contains("network")
        || lower.contains("unreachable")
        || lower.contains("resolve")
        || lower.contains("dns")
        || lower.contains("socket")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
        || lower.contains("bad gateway")
        || lower.contains("service unavailable")
        || lower.contains("gateway timeout")
        || lower.contains("ocsp response error")
        || lower.contains("could not send")
        || lower.contains("try later")
}

/// Strictly classifies KalkanCrypt `KEY_USAGE` and `EXT_KEY_USAGE` strings with OID token boundaries
/// and support for universal GOST 2022 (`AuthAndSign`) keys.
pub(crate) fn classify_kalkan_key_usage(ku: &str, eku: &str) -> KzCertUsage {
    let eku_tokens = split_oid_tokens(eku);
    let eku_lower = eku.to_ascii_lowercase();
    let has_client_auth = eku_tokens.iter().any(|t| *t == "1.3.6.1.5.5.7.3.2" || t.eq_ignore_ascii_case("clientauth"))
        || eku_lower.contains("tls web client authentication");

    let ku_lower = ku.to_ascii_lowercase();
    let ku_tokens = split_oid_tokens(&ku_lower);
    let has_digital_signature = ku_tokens.contains(&"digitalsignature") || ku_lower.contains("digital signature");
    let has_non_repudiation = ku_tokens.contains(&"nonrepudiation")
        || ku_lower.contains("non repudiation")
        || ku_tokens.contains(&"contentcommitment")
        || ku_lower.contains("content commitment");

    let can_auth = has_client_auth && has_digital_signature;
    let can_sign = has_non_repudiation;

    match (can_auth, can_sign) {
        (true, true) => KzCertUsage::AuthAndSign,
        (true, false) => KzCertUsage::Auth,
        (false, true) => KzCertUsage::Sign,
        (false, false) => KzCertUsage::Unknown,
    }
}

fn split_oid_tokens(s: &str) -> Vec<&str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')).filter(|t| !t.is_empty()).collect()
}

fn strip_prop_prefix(raw: &str) -> String {
    match raw.split_once('=') {
        Some((_, v)) => v.trim().to_owned(),
        None => raw.trim().to_owned(),
    }
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ascii_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses KalkanCrypt `NOTBEFORE` / `NOTAFTER` strings safely (ASCII-checked, checked arithmetic,
/// fail-closed on unknown timezones).
pub(crate) fn parse_kalkan_timestamp(raw: &str) -> Option<i64> {
    let val = strip_prop_prefix(raw);
    if !val.is_ascii() || val.is_empty() {
        return None;
    }
    if let Ok(epoch) = val.parse::<i64>() {
        return Some(epoch);
    }

    let parts: Vec<&str> = val.split_whitespace().collect();

    // Format 1: DD.MM.YYYY HH:MM:SS [TZ] or YYYY.MM.DD HH:MM:SS [TZ]
    if parts.len() >= 2 && parts[0].contains('.') {
        let dmy: Vec<&str> = parts[0].split('.').collect();
        let (hms_str, inline_tz) = split_time_and_tz(parts[1]);
        let hms: Vec<&str> = hms_str.split(':').collect();
        if dmy.len() == 3 && hms.len() == 3 {
            let (year, month, day) = if dmy[0].len() == 4 {
                (parse_ascii_i64(dmy[0])?, parse_ascii_u32(dmy[1])?, parse_ascii_u32(dmy[2])?)
            } else if dmy[2].len() == 4 {
                (parse_ascii_i64(dmy[2])?, parse_ascii_u32(dmy[1])?, parse_ascii_u32(dmy[0])?)
            } else {
                return None;
            };
            let hour = parse_ascii_i64(hms[0])?;
            let min = parse_ascii_i64(hms[1])?;
            let sec = parse_ascii_i64(hms[2])?;
            let tz_token = inline_tz.or_else(|| parts.get(2).copied());
            let offset_secs = match tz_token {
                Some(tz) => parse_tz_offset(tz)?,
                None => 0,
            };
            let utc_secs = civil_to_unix_secs(year, month, day, hour, min, sec)?;
            return utc_secs.checked_sub(offset_secs);
        }
    }

    // Format 2: YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|±HH:MM|TZ]
    let iso_norm = if val.len() > 10 && val.as_bytes()[10] == b'T' {
        format!("{} {}", &val[..10], &val[11..])
    } else {
        val.clone()
    };
    let iso_parts: Vec<&str> = iso_norm.split_whitespace().collect();
    if iso_parts.len() >= 2 && iso_parts[0].contains('-') {
        let ymd: Vec<&str> = iso_parts[0].split('-').collect();
        let (time_no_z, had_z) = match iso_parts[1].strip_suffix(['Z', 'z']) {
            Some(s) => (s, true),
            None => (iso_parts[1], false),
        };
        let (hms_str, inline_tz) = split_time_and_tz(time_no_z);
        let hms: Vec<&str> = hms_str.split(':').collect();
        if ymd.len() == 3 && hms.len() == 3 {
            let year = parse_ascii_i64(ymd[0])?;
            let month = parse_ascii_u32(ymd[1])?;
            let day = parse_ascii_u32(ymd[2])?;
            let hour = parse_ascii_i64(hms[0])?;
            let min = parse_ascii_i64(hms[1])?;
            let (sec_str, frac_opt) = match hms[2].split_once('.') {
                Some((s, f)) => (s, Some(f)),
                None => (hms[2], None),
            };
            if let Some(frac) = frac_opt
                && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            let sec = parse_ascii_i64(sec_str)?;
            let offset_secs = if had_z {
                0
            } else if let Some(tz) = inline_tz.or_else(|| iso_parts.get(2).copied()) {
                parse_tz_offset(tz)?
            } else {
                0
            };
            let utc_secs = civil_to_unix_secs(year, month, day, hour, min, sec)?;
            return utc_secs.checked_sub(offset_secs);
        }
    }

    // Format 3: OpenSSL `MMM DD HH:MM:SS YYYY [TZ]` (e.g. `Jan 15 10:30:00 2025 GMT`)
    if parts.len() >= 4
        && let Some(month) = parse_english_month(parts[0])
    {
        let day = parse_ascii_u32(parts[1])?;
        let hms: Vec<&str> = parts[2].split(':').collect();
        if hms.len() != 3 {
            return None;
        }
        let hour = parse_ascii_i64(hms[0])?;
        let min = parse_ascii_i64(hms[1])?;
        let sec = parse_ascii_i64(hms[2])?;
        let year = parse_ascii_i64(parts[3])?;
        let offset_secs = match parts.get(4).copied() {
            Some(tz) => parse_tz_offset(tz)?,
            None => 0,
        };
        let utc_secs = civil_to_unix_secs(year, month, day, hour, min, sec)?;
        return utc_secs.checked_sub(offset_secs);
    }

    None
}

fn parse_english_month(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn split_time_and_tz(s: &str) -> (&str, Option<&str>) {
    if let Some(pos) = s.rfind(['+', '-'])
        && pos >= 8
    {
        return (&s[..pos], Some(&s[pos..]));
    }
    (s, None)
}

fn parse_tz_offset(tz: &str) -> Option<i64> {
    let t = tz.trim();
    if !t.is_ascii() || t.is_empty() {
        return None;
    }
    if t.eq_ignore_ascii_case("Z") || t.eq_ignore_ascii_case("UTC") || t.eq_ignore_ascii_case("GMT") {
        return Some(0);
    }
    if t.eq_ignore_ascii_case("ALMT") || t.eq_ignore_ascii_case("QYZT") || t.eq_ignore_ascii_case("AQTT") {
        // Kazakhstan unified UTC+5 since March 2024.
        return Some(5 * 3600);
    }
    let sign = match t.as_bytes().first()? {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let rest = t.get(1..)?;
    let (hh, mm) = if let Some((h, m)) = rest.split_once(':') {
        (parse_ascii_i64(h)?, parse_ascii_i64(m)?)
    } else if rest.len() == 4 {
        (parse_ascii_i64(rest.get(0..2)?)?, parse_ascii_i64(rest.get(2..4)?)?)
    } else {
        return None;
    };
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) {
        return None;
    }
    sign.checked_mul(hh * 3600 + mm * 60)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn civil_to_unix_secs(year: i64, month: u32, day: u32, hour: i64, min: i64, sec: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y.rem_euclid(400)).ok()?;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era.checked_mul(146_097)?.checked_add(i64::try_from(doe).ok()?)?.checked_sub(719_468)?;
    days.checked_mul(86_400)?.checked_add(hour.checked_mul(3600)?)?.checked_add(min.checked_mul(60)?)?.checked_add(sec)
}

pub(crate) fn classify_revocation_error(reason: &str) -> KzRejectCode {
    let lower = reason.to_lowercase();
    if lower.contains("revok") || lower.contains("отозв") || lower.contains("suspend") || lower.contains("приостанов")
    {
        KzRejectCode::CertificateRevoked
    } else if lower.contains("expir") || lower.contains("not yet valid") || lower.contains("истек") {
        KzRejectCode::CertificateExpired
    } else if lower.contains("untrusted")
        || lower.contains("not trusted")
        || lower.contains("local issuer")
        || lower.contains("self signed")
        || lower.contains("chain error")
        || lower.contains("цепочк")
    {
        KzRejectCode::UntrustedChain
    } else {
        KzRejectCode::RevocationCheckFailed
    }
}

fn parse_subject_dn_fields(dn: &str) -> (Option<String>, Option<String>, String, Option<String>, bool) {
    let mut iin: Option<String> = None;
    let mut bin: Option<String> = None;
    let mut cn: Option<String> = None;
    let mut given: Option<String> = None;
    let mut org: Option<String> = None;
    let mut iin_conflict = false;
    let mut bin_conflict = false;

    let mut trimmed = dn.trim();
    // Explicitly strip OpenSSL/Kalkan `subject=` prefix safely without slicing mid-UTF-8 char!
    if trimmed.as_bytes().get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"subject=")) {
        trimmed = trimmed[8..].trim();
    }
    let is_slash = trimmed.starts_with('/');
    let sep = if is_slash { '/' } else { ',' };
    for part in split_dn_quoted(trimmed, sep, !is_slash) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        for ava in split_dn_quoted(part, '+', !is_slash) {
            let Some((k, v)) = ava.trim().split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_uppercase();
            let val = unescape_dn_val(v.trim());
            let val = val.trim().to_owned();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "SERIALNUMBER" | "2.5.4.5" => {
                    if let Some(s) = val.strip_prefix("IIN").or_else(|| val.strip_prefix("iin")) {
                        let candidate = s.trim().to_owned();
                        if !candidate.is_empty() {
                            match &iin {
                                Some(prev) if prev != &candidate => iin_conflict = true,
                                None if !iin_conflict => iin = Some(candidate),
                                _ => {}
                            }
                        }
                    }
                }
                "OU" | "2.5.4.11" => {
                    if let Some(s) = val.strip_prefix("BIN").or_else(|| val.strip_prefix("bin")) {
                        let candidate = s.trim().to_owned();
                        if !candidate.is_empty() {
                            match &bin {
                                Some(prev) if prev != &candidate => bin_conflict = true,
                                None if !bin_conflict => bin = Some(candidate),
                                _ => {}
                            }
                        }
                    }
                }
                "CN" | "2.5.4.3" => cn = Some(val),
                "G" | "GIVENNAME" | "2.5.4.42" => given = Some(val),
                "O" | "2.5.4.10" => org = Some(val),
                _ => {}
            }
        }
    }
    let has_conflict = iin_conflict || bin_conflict;
    if has_conflict {
        iin = None;
        bin = None;
    }
    let full_name = match (cn, given) {
        (Some(c), Some(g)) if !c.contains(&g) => format!("{c} {g}"),
        (Some(c), _) => c,
        (None, Some(g)) => g,
        (None, None) => String::new(),
    };
    (iin, bin, full_name, org, has_conflict)
}

fn split_dn_quoted(input: &str, sep: char, track_quotes: bool) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' if track_quotes => in_quotes = !in_quotes,
            c if c == sep && !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + sep.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn unescape_dn_val(raw: &str) -> String {
    let s = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') { &raw[1..raw.len() - 1] } else { raw };
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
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
                let Some(ch) = s[i..].chars().next() else {
                    break;
                };
                out.push(ch);
                i += ch.len_utf8();
            }
        } else {
            flush_hex(&mut hex_buf, &mut out);
            let Some(ch) = s[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    flush_hex(&mut hex_buf, &mut out);
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::*;

    pub(crate) static TEST_ENGINE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // ── Synthetic ASN.1 builders for Miri-safe unit & FFI tests ────────────

    fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_der_tlv(tag, val, &mut out).unwrap();
        out
    }

    fn build_minimal_cms_der(attached_payload: Option<&[u8]>, signer_count: usize) -> Vec<u8> {
        // OID 1.2.840.113549.1.7.2 (signedData)
        let oid_signed_data = tlv(TAG_OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
        // OID 1.2.840.113549.1.7.1 (data)
        let oid_data = tlv(TAG_OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
        let mut encap_inner = oid_data;
        if let Some(p) = attached_payload {
            encap_inner.extend_from_slice(&tlv(0xA0, &tlv(TAG_OCTET_STRING, p)));
        }
        let encap = tlv(TAG_SEQUENCE, &encap_inner);
        let mut signers_inner = Vec::new();
        for _ in 0..signer_count {
            signers_inner.extend_from_slice(&tlv(TAG_SEQUENCE, &tlv(TAG_INTEGER, &[1])));
        }
        let mut sd_inner = Vec::new();
        sd_inner.extend_from_slice(&tlv(TAG_INTEGER, &[1]));
        sd_inner.extend_from_slice(&tlv(TAG_SET, &[]));
        sd_inner.extend_from_slice(&encap);
        sd_inner.extend_from_slice(&tlv(TAG_SET, &signers_inner));
        let signed_data = tlv(TAG_SEQUENCE, &sd_inner);
        let mut ci_inner = oid_signed_data;
        ci_inner.extend_from_slice(&tlv(0xA0, &signed_data));
        tlv(TAG_SEQUENCE, &ci_inner)
    }

    fn build_indefinite_ber_cms(attached_payload: &[u8]) -> Vec<u8> {
        // Wrap the DER CMS body in an indefinite-length SEQUENCE (`30 80 ... 00 00`) with a
        // constructed OCTET STRING (`24 80 04 .. 04 .. 00 00`) for eContent!
        let oid_signed_data = tlv(TAG_OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
        let oid_data = tlv(TAG_OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
        let half = attached_payload.len() / 2;
        let mut constructed_os = vec![TAG_CONSTRUCTED_OCTET_STRING, 0x80];
        constructed_os.extend_from_slice(&tlv(TAG_OCTET_STRING, &attached_payload[..half]));
        constructed_os.extend_from_slice(&tlv(TAG_OCTET_STRING, &attached_payload[half..]));
        constructed_os.extend_from_slice(&[0x00, 0x00]);
        let mut encap_inner = oid_data;
        encap_inner.extend_from_slice(&tlv(0xA0, &constructed_os));
        let encap = tlv(TAG_SEQUENCE, &encap_inner);
        let mut sd_inner = Vec::new();
        sd_inner.extend_from_slice(&tlv(TAG_INTEGER, &[1]));
        sd_inner.extend_from_slice(&tlv(TAG_SET, &[]));
        sd_inner.extend_from_slice(&encap);
        sd_inner.extend_from_slice(&tlv(TAG_SET, &tlv(TAG_SEQUENCE, &tlv(TAG_INTEGER, &[1]))));
        let signed_data = tlv(TAG_SEQUENCE, &sd_inner);

        let mut ber = vec![TAG_SEQUENCE, 0x80];
        ber.extend_from_slice(&oid_signed_data);
        ber.push(0xA0);
        ber.push(0x80);
        ber.extend_from_slice(&signed_data);
        ber.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        ber
    }

    fn build_minimal_x509_der(issuer_cn: &str, subject_cn: &str, is_ca: Option<bool>) -> Vec<u8> {
        let name = |cn: &str| {
            let oid_cn = tlv(TAG_OID, &[0x55, 0x04, 0x03]);
            let val = tlv(0x0C, cn.as_bytes());
            let mut atv = oid_cn;
            atv.extend_from_slice(&val);
            tlv(TAG_SEQUENCE, &tlv(TAG_SET, &tlv(TAG_SEQUENCE, &atv)))
        };
        let mut tbs = Vec::new();
        // v3
        tbs.extend_from_slice(&tlv(0xA0, &tlv(TAG_INTEGER, &[2])));
        // serialNumber
        tbs.extend_from_slice(&tlv(TAG_INTEGER, &[1]));
        // signature
        tbs.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        // issuer
        tbs.extend_from_slice(&name(issuer_cn));
        // validity
        tbs.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        // subject
        tbs.extend_from_slice(&name(subject_cn));
        // spki
        tbs.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        if let Some(ca) = is_ca {
            let bc_oid = tlv(TAG_OID, &[0x55, 0x1D, 0x13]); // 2.5.29.19
            let bc_val = if ca { tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[0xFF])) } else { tlv(TAG_SEQUENCE, &[]) };
            let mut ext = bc_oid;
            ext.extend_from_slice(&tlv(TAG_OCTET_STRING, &bc_val));
            let exts = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &ext));
            tbs.extend_from_slice(&tlv(0xA3, &exts));
        }
        let mut cert_inner = tlv(TAG_SEQUENCE, &tbs);
        cert_inner.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        cert_inner.extend_from_slice(&tlv(0x03, &[0x00]));
        tlv(TAG_SEQUENCE, &cert_inner)
    }

    // ── Thread-local mock vtable harness (100% Miri-compatible!) ───────────

    #[derive(Default)]
    struct MockFfiState {
        init_calls: usize,
        xml_finalize_calls: usize,
        finalize_calls: usize,
        verify_data_calls: usize,
        last_verify_flags: c_int,
        last_in_data_was_null: bool,
        verify_data_out_payload: Vec<u8>,
        verify_data_cert_pem: String,
        verify_data_info: String,
        verify_data_rc: c_ulong,
        verify_xml_rc: c_ulong,
        verify_xml_info: String,
        xml_cert_pem: String,
        /// Per-path responses for `X509ValidateCertificate` (path_substring -> (rc, out_info))
        validate_rules: Vec<(String, c_ulong, String)>,
        validate_default: (c_ulong, String),
        validate_retry_once: bool,
        cert_prop_retry_once: bool,
        last_err_retry_once: bool,
        last_err_str: String,
        last_err_code: c_ulong,
        loaded_ca_calls: Vec<(String, c_int)>,
    }

    thread_local! {
        static MOCK_STATE: RefCell<MockFfiState> = RefCell::new(MockFfiState::default());
    }

    fn reset_mock_state(f: impl FnOnce(&mut MockFfiState)) {
        MOCK_STATE.with(|cell| {
            let mut st = MockFfiState {
                verify_data_cert_pem: "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----".into(),
                verify_data_info: "VerifyData OK".into(),
                verify_xml_info: "VerifyXML OK".into(),
                xml_cert_pem: "-----BEGIN CERTIFICATE-----\nMOCKXML\n-----END CERTIFICATE-----".into(),
                validate_default: (0, "Certificate is valid. OCSP status: GOOD".into()),
                ..Default::default()
            };
            f(&mut st);
            *cell.borrow_mut() = st;
        });
    }

    /// # Safety
    /// Caller guarantees `dst` is writable for `*dst_len` bytes and `dst_len` is a valid aligned pointer.
    unsafe fn write_c_buf(dst: *mut c_char, dst_len: *mut c_int, bytes: &[u8]) -> c_ulong {
        // SAFETY: `dst_len` is valid for reading per function safety contract.
        let raw_cap = unsafe { *dst_len };
        let cap = usize::try_from(raw_cap).unwrap_or(0);
        if bytes.len() + 1 > cap {
            return KCR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `dst` is writable for `cap >= bytes.len() + 1` bytes and does not overlap `bytes`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), dst, bytes.len()) };
        // SAFETY: `bytes.len() < cap`, so `dst.add(bytes.len())` stays within the caller's allocation.
        let nul_ptr = unsafe { dst.add(bytes.len()) };
        // SAFETY: `nul_ptr` is within the writable caller buffer.
        unsafe { *nul_ptr = 0 };
        let written = c_int::try_from(bytes.len()).unwrap_or(c_int::MAX);
        // SAFETY: `dst_len` is valid for writing per function safety contract.
        unsafe { *dst_len = written };
        0
    }

    unsafe extern "C" fn mock_kc_init() -> c_ulong {
        MOCK_STATE.with(|s| s.borrow_mut().init_calls += 1);
        0
    }

    unsafe extern "C" fn mock_kc_xml_finalize() -> c_ulong {
        MOCK_STATE.with(|s| s.borrow_mut().xml_finalize_calls += 1);
        0
    }

    unsafe extern "C" fn mock_kc_finalize() {
        MOCK_STATE.with(|s| s.borrow_mut().finalize_calls += 1);
    }

    unsafe extern "C" fn mock_load_cert_from_file(cert_path: *const c_char, cert_type: c_int) -> c_ulong {
        // SAFETY: `cert_path` is a NUL-terminated C string passed by `load_ca_bundle`.
        let path = unsafe { CStr::from_ptr(cert_path) }.to_string_lossy().into_owned();
        MOCK_STATE.with(|s| s.borrow_mut().loaded_ca_calls.push((path, cert_type)));
        0
    }

    unsafe extern "C" fn mock_get_last_error() -> c_ulong {
        MOCK_STATE.with(|s| s.borrow().last_err_code)
    }

    unsafe extern "C" fn mock_get_last_error_string(error_string: *mut c_char, buf_size: *mut c_int) -> c_ulong {
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.last_err_retry_once {
                st.last_err_retry_once = false;
                return KCR_BUFFER_TOO_SMALL;
            }
            let bytes = st.last_err_str.as_bytes();
            // SAFETY: `error_string` and `buf_size` are valid output pointers from `last_error_string`.
            unsafe { write_c_buf(error_string, buf_size, bytes) }
        })
    }

    unsafe extern "C" fn mock_cert_get_info(
        _in_cert: *const c_char,
        _in_cert_len: c_int,
        prop_id: c_int,
        out_data: *mut c_uchar,
        out_data_len: *mut c_int,
    ) -> c_ulong {
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.cert_prop_retry_once && prop_id == KC_CERTPROP_SUBJECT_DN {
                st.cert_prop_retry_once = false;
                return KCR_BUFFER_TOO_SMALL;
            }
            let text: &str = match prop_id {
                KC_CERTPROP_SUBJECT_DN => {
                    "subject=CN=TEST USER,SERIALNUMBER=IIN900101300123,OU=BIN240540001234,O=ACME LLP"
                }
                KC_CERTPROP_ISSUER_COMMONNAME => "CN=NCA RK GOST 2022",
                KC_CERTPROP_CERT_SN => "serialNumber=ABCDEF0123",
                KC_CERTPROP_NOTBEFORE => "notBefore=2025-01-01T00:00:00Z",
                KC_CERTPROP_NOTAFTER => "notAfter=2030-01-01T00:00:00Z",
                KC_CERTPROP_KEY_USAGE => "digitalSignature, nonRepudiation",
                KC_CERTPROP_EXT_KEY_USAGE => "1.3.6.1.5.5.7.3.2",
                _ => return 1,
            };
            // SAFETY: `out_data` and `out_data_len` are valid output pointers from `cert_prop`.
            unsafe { write_c_buf(out_data.cast::<c_char>(), out_data_len, text.as_bytes()) }
        })
    }

    unsafe extern "C" fn mock_validate_cert(
        _in_cert: *const c_char,
        _in_cert_len: c_int,
        _valid_type: c_int,
        valid_path: *const c_char,
        _check_time: c_longlong,
        out_info: *mut c_char,
        out_info_len: *mut c_int,
        _flags: c_int,
        _get_resp: *mut c_char,
        get_resp_len: *mut c_int,
    ) -> c_ulong {
        // SAFETY: `valid_path` is a NUL-terminated C string from `run_validate_certificate`.
        let path = unsafe { CStr::from_ptr(valid_path) }.to_string_lossy().into_owned();
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.validate_retry_once {
                st.validate_retry_once = false;
                return KCR_BUFFER_TOO_SMALL;
            }
            // SAFETY: `get_resp_len` is a valid out-pointer from `run_validate_certificate`.
            unsafe { *get_resp_len = 0 };
            let (rc, info) = st
                .validate_rules
                .iter()
                .find(|(needle, _, _)| path.contains(needle.as_str()))
                .map(|(_, rc, info)| (*rc, info.clone()))
                .unwrap_or_else(|| st.validate_default.clone());
            // SAFETY: `out_info` and `out_info_len` are valid output pointers from `run_validate_certificate`.
            let _ = unsafe { write_c_buf(out_info, out_info_len, info.as_bytes()) };
            rc
        })
    }

    unsafe extern "C" fn mock_verify_data(
        _alias: *const c_char,
        flags: c_int,
        in_data: *const c_char,
        _in_data_len: c_int,
        _inout_sign: *mut c_uchar,
        _inout_sign_len: c_int,
        out_data: *mut c_char,
        out_data_len: *mut c_int,
        out_verify_info: *mut c_char,
        out_verify_info_len: *mut c_int,
        in_cert_id: c_int,
        out_cert: *mut c_char,
        out_cert_len: *mut c_int,
    ) -> c_ulong {
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if in_cert_id == 2 {
                // SAFETY: `out_cert_len` is a valid out-pointer from `verify_cms`.
                unsafe { *out_cert_len = 0 };
                return 0x08F0_0099;
            }
            st.verify_data_calls += 1;
            st.last_verify_flags = flags;
            st.last_in_data_was_null = in_data.is_null();
            if st.verify_data_rc != 0 {
                return st.verify_data_rc;
            }
            let info = st.verify_data_info.clone();
            let cert = st.verify_data_cert_pem.clone();
            let payload = st.verify_data_out_payload.clone();
            // SAFETY: `out_verify_info` and `out_verify_info_len` are valid output pointers from `verify_cms`.
            let _ = unsafe { write_c_buf(out_verify_info, out_verify_info_len, info.as_bytes()) };
            // SAFETY: `out_cert` and `out_cert_len` are valid output pointers from `verify_cms`.
            let _ = unsafe { write_c_buf(out_cert, out_cert_len, cert.as_bytes()) };
            if (flags & KC_DETACHED_DATA) == 0 {
                // SAFETY: `out_data_len` is a valid out-pointer from `verify_cms`.
                let raw_cap = unsafe { *out_data_len };
                let cap = usize::try_from(raw_cap).unwrap_or(0);
                if payload.len() <= cap {
                    // SAFETY: `out_data` is writable for `cap >= payload.len()` bytes and non-overlapping.
                    unsafe {
                        std::ptr::copy_nonoverlapping(payload.as_ptr().cast::<c_char>(), out_data, payload.len());
                    }
                    let written = c_int::try_from(payload.len()).unwrap_or(c_int::MAX);
                    // SAFETY: `out_data_len` is valid for writing.
                    unsafe { *out_data_len = written };
                }
            }
            0
        })
    }

    unsafe extern "C" fn mock_verify_xml(
        _alias: *const c_char,
        _flags: c_int,
        _in_data: *const c_char,
        _in_data_len: c_int,
        out_verify_info: *mut c_char,
        out_verify_info_len: *mut c_int,
    ) -> c_ulong {
        MOCK_STATE.with(|cell| {
            let st = cell.borrow();
            if st.verify_xml_rc != 0 {
                return st.verify_xml_rc;
            }
            // SAFETY: `out_verify_info` and `out_verify_info_len` are valid output pointers from `verify_xml`.
            let _ = unsafe { write_c_buf(out_verify_info, out_verify_info_len, st.verify_xml_info.as_bytes()) };
            0
        })
    }

    unsafe extern "C" fn mock_get_cert_from_xml(
        _in_xml: *const c_char,
        _in_xml_len: c_int,
        _in_sign_id: c_int,
        out_cert: *mut c_char,
        out_cert_len: *mut c_int,
    ) -> c_ulong {
        MOCK_STATE.with(|cell| {
            let st = cell.borrow();
            // SAFETY: `out_cert` and `out_cert_len` are valid output pointers from `verify_xml`.
            unsafe { write_c_buf(out_cert, out_cert_len, st.xml_cert_pem.as_bytes()) }
        })
    }

    struct SyncVtable(KcFunctionList);

    // SAFETY: `KcFunctionList` in tests is an immutable C function-pointer table with null unused slots.
    unsafe impl Sync for SyncVtable {}

    static MOCK_VTABLE: SyncVtable = SyncVtable(KcFunctionList {
        kc_init: Some(mock_kc_init),
        kc_get_tokens: std::ptr::null(),
        kc_get_certificates_list: std::ptr::null(),
        kc_load_keystore: std::ptr::null(),
        x509_load_certificate_from_file: Some(mock_load_cert_from_file),
        x509_load_certificate_from_buffer: std::ptr::null(),
        x509_export_certificate_from_store: std::ptr::null(),
        x509_certificate_get_info: Some(mock_cert_get_info),
        x509_validate_certificate: Some(mock_validate_cert),
        hash_data: std::ptr::null(),
        sign_hash: std::ptr::null(),
        sign_data: std::ptr::null(),
        sign_xml: std::ptr::null(),
        verify_data: Some(mock_verify_data),
        verify_xml: Some(mock_verify_xml),
        kc_get_cert_from_xml: Some(mock_get_cert_from_xml),
        kc_get_sig_alg_from_xml: std::ptr::null(),
        kc_get_last_error: Some(mock_get_last_error),
        kc_get_last_error_string: Some(mock_get_last_error_string),
        kc_xml_finalize: Some(mock_kc_xml_finalize),
        kc_finalize: Some(mock_kc_finalize),
        kc_tsa_set_url: std::ptr::null(),
        kc_get_time_from_sig: std::ptr::null(),
        kc_set_proxy: std::ptr::null(),
        kc_get_cert_from_cms: std::ptr::null(),
        sign_wsse: std::ptr::null(),
        zip_con_verify: std::ptr::null(),
        zip_con_sign: std::ptr::null(),
        kc_get_cert_from_zip_file: std::ptr::null(),
    });

    fn make_mock_engine(config: KalkanRuntimeConfig) -> KalkanEngine {
        let guard = EngineActiveGuard::acquire().expect("acquire singleton guard");
        KalkanEngine::validate_and_init_vtable(&MOCK_VTABLE.0).expect("init mock vtable");
        let mut engine = KalkanEngine::from_initialized_parts(None, &raw const MOCK_VTABLE.0, config, guard);
        // Fixed timestamp inside 2025..2030 validity window (avoids SystemTime::now() under Miri isolation).
        engine.now_unix_override = Some(1_760_000_000);
        engine
    }

    #[test]
    fn mock_vtable_verify_cms_attached_ber_detached_and_multisigner() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        let payload = b"unbatch-auth-challenge-nonce-1234";
        let expected_b64 = BASE64_STD.encode(payload);

        // 1. Attached indefinite-length BER CMS -> canonicalized to DER, KC_SIGN_CMS | KC_IN_DER, non-null in_data!
        reset_mock_state(|st| {
            st.verify_data_out_payload = payload.to_vec();
        });
        {
            let mut eng = make_mock_engine(KalkanRuntimeConfig::default());
            let ber_cms = build_indefinite_ber_cms(payload);
            let verified = eng
                .verify_cms(
                    &BASE64_STD.encode(&ber_cms),
                    &expected_b64,
                    KzKeyUsagePolicy::AuthOnly,
                    RevocationMode::Ocsp,
                )
                .expect("attached BER CMS must verify");
            assert_eq!(verified.iin, "900101300123");
            assert_eq!(verified.bin.as_deref(), Some("240540001234"));
            assert_eq!(verified.key_usage, KzCertUsage::AuthAndSign);
            assert!(verified.revocation_checked);
            assert_eq!(verified.payload_bytes, payload);

            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.verify_data_calls, 1);
                assert_eq!(st.last_verify_flags, KC_SIGN_CMS | KC_IN_DER);
                assert!(!st.last_in_data_was_null, "attached in_data must be non-null c\"\"");
            });

            // 2. Detached DER CMS -> KC_SIGN_CMS | KC_IN_DER | KC_DETACHED_DATA in 1 deterministic call!
            let detached_cms = build_minimal_cms_der(None, 1);
            let det = eng
                .verify_cms(
                    &BASE64_STD.encode(&detached_cms),
                    &expected_b64,
                    KzKeyUsagePolicy::SignOnly,
                    RevocationMode::Ocsp,
                )
                .expect("detached DER CMS must verify");
            assert_eq!(det.payload_bytes, payload);
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.verify_data_calls, 2);
                assert_eq!(st.last_verify_flags, KC_SIGN_CMS | KC_IN_DER | KC_DETACHED_DATA);
            });

            // 3. Multi-signer CMS rejected locally BEFORE VerifyData is even called!
            let multi_cms = build_minimal_cms_der(Some(payload), 2);
            let err = eng
                .verify_cms(
                    &BASE64_STD.encode(&multi_cms),
                    &expected_b64,
                    KzKeyUsagePolicy::AuthOnly,
                    RevocationMode::Ocsp,
                )
                .unwrap_err();
            assert!(matches!(err, KalkanError::Rejected { code: KzRejectCode::InvalidSignature, .. }));
            MOCK_STATE.with(|s| assert_eq!(s.borrow().verify_data_calls, 2));
        }
        MOCK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.init_calls, 1);
            assert_eq!(st.xml_finalize_calls, 1);
            assert_eq!(st.finalize_calls, 1);
        });
    }

    #[test]
    fn mock_vtable_check_all_crls_detects_delta_crl_revocation() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        reset_mock_state(|st| {
            // Base CRL says GOOD, delta CRL says REVOKED -> MUST NOT return early on base CRL!
            st.validate_rules = vec![
                ("nca_gost2022.crl".into(), 0, "Certificate is valid. CRL status: GOOD".into()),
                ("nca_d_gost2022.crl".into(), 0, "CRL status: REVOKED".into()),
            ];
        });
        let mut eng = make_mock_engine(KalkanRuntimeConfig::default());
        eng.crl_files = vec![
            (PathBuf::from("/crl/nca_gost2022.crl"), UNIX_EPOCH),
            (PathBuf::from("/crl/nca_d_gost2022.crl"), UNIX_EPOCH),
        ];
        let err = eng.validate_revocation(c"MOCKCERT", RevocationMode::OfflineCrl).unwrap_err();
        assert!(
            matches!(err, KalkanError::Rejected { code: KzRejectCode::CertificateRevoked, .. }),
            "revocation in delta CRL must never be masked by base CRL: {err:?}"
        );
    }

    #[test]
    fn mock_vtable_verify_xml_retry_buffers_and_drop_cleanup() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        reset_mock_state(|st| {
            st.validate_retry_once = true;
            st.cert_prop_retry_once = true;
            st.last_err_retry_once = true;
            st.last_err_str = "custom kalkan error after retry".into();
        });
        let good_xml = r#"<doc><payload>1</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"#;
        {
            let mut eng = make_mock_engine(KalkanRuntimeConfig::default());
            assert_eq!(eng.last_error_string(), "custom kalkan error after retry");
            let verified = eng
                .verify_xml(good_xml, KzKeyUsagePolicy::AuthOnly, RevocationMode::Ocsp)
                .expect("VerifyXML must succeed after KCR_BUFFER_TOO_SMALL retries");
            assert_eq!(verified.iin, "900101300123");
            assert_eq!(verified.payload_bytes, good_xml.as_bytes());
            // VerifyXML DropGuard must have called KC_XMLFinalize once already.
            MOCK_STATE.with(|s| assert_eq!(s.borrow().xml_finalize_calls, 1));

            // Empty outInfo with rc==0 MUST fail closed!
            MOCK_STATE.with(|s| s.borrow_mut().validate_default = (0, String::new()));
            let empty_err = eng.validate_revocation(c"MOCKCERT", RevocationMode::Ocsp).unwrap_err();
            assert!(matches!(empty_err, KalkanError::Rejected { code: KzRejectCode::RevocationCheckFailed, .. }));
        }
        // Engine Drop must call KC_XMLFinalize (2nd time) and KC_Finalize (1st time).
        MOCK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.xml_finalize_calls, 2);
            assert_eq!(st.finalize_calls, 1);
        });
    }

    #[test]
    fn classifies_x509_ca_roles_from_der_and_pem_without_filename_heuristics() {
        let root_der = build_minimal_x509_der("NCA ROOT", "NCA ROOT", Some(true));
        let inter_der = build_minimal_x509_der("NCA ROOT", "NCA INTERMEDIATE", Some(true));
        let leaf_der = build_minimal_x509_der("NCA INTERMEDIATE", "END USER", Some(false));
        let root_pem =
            format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", BASE64_STD.encode(&root_der));
        assert_eq!(classify_x509_ca_role(&root_der), Ok(X509CaRole::Root));
        assert_eq!(classify_x509_ca_role(root_pem.as_bytes()), Ok(X509CaRole::Root));
        assert_eq!(classify_x509_ca_role(&inter_der), Ok(X509CaRole::Intermediate));
        assert_eq!(classify_x509_ca_role(&leaf_der), Ok(X509CaRole::EndEntity));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn load_ca_bundle_uses_x509_classification_and_requires_root() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("unbatch-ca-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Deliberately name the root cert `nca_gost2022.cer` (NO "root" substring!) and
        // the intermediate cert `root_looking_subca.cer` (HAS "root" substring!).
        let root_der = build_minimal_x509_der("NCA ROOT", "NCA ROOT", Some(true));
        let inter_der = build_minimal_x509_der("NCA ROOT", "NCA SUB", Some(true));
        let leaf_der = build_minimal_x509_der("NCA SUB", "ALICE", Some(false));
        std::fs::write(dir.join("nca_gost2022.cer"), &root_der).unwrap();
        std::fs::write(dir.join("root_looking_subca.cer"), &inter_der).unwrap();
        std::fs::write(dir.join("leaf.cer"), &leaf_der).unwrap();

        reset_mock_state(|_| {});
        {
            let eng = make_mock_engine(KalkanRuntimeConfig { ca_bundle_dir: Some(dir.clone()), ..Default::default() });
            eng.load_ca_bundle().expect("CA bundle with 1 root + 1 intermediate must load");
            MOCK_STATE.with(|s| {
                let calls = &s.borrow().loaded_ca_calls;
                assert_eq!(calls.len(), 2, "leaf cert must be skipped");
                assert!(calls[0].0.ends_with("nca_gost2022.cer"));
                assert_eq!(calls[0].1, KC_CERT_CA, "real root must be loaded as KC_CERT_CA regardless of filename");
                assert!(calls[1].0.ends_with("root_looking_subca.cer"));
                assert_eq!(calls[1].1, KC_CERT_INTERMEDIATE, "sub-CA must be loaded as KC_CERT_INTERMEDIATE");
            });
        }

        // Verify symlinked CA cert & CRL files (e.g., Kubernetes ConfigMap mounts) are followed cleanly.
        #[cfg(unix)]
        {
            let target_dir = dir.join("..data");
            std::fs::create_dir_all(&target_dir).unwrap();
            let real_root = target_dir.join("real_root.cer");
            let real_crl = target_dir.join("nca_gost2022.crl");
            std::fs::write(&real_root, &root_der).unwrap();
            std::fs::write(&real_crl, b"mock-crl").unwrap();
            std::os::unix::fs::symlink(&real_root, dir.join("linked_root.cer")).unwrap();
            std::os::unix::fs::symlink(&real_crl, dir.join("nca_gost2022.crl")).unwrap();

            reset_mock_state(|_| {});
            let mut eng = make_mock_engine(KalkanRuntimeConfig {
                ca_bundle_dir: Some(dir.clone()),
                crl_dir: Some(dir.clone()),
                ..Default::default()
            });
            eng.load_ca_bundle().expect("symlinked Root CA (Kubernetes ConfigMap style) must load");
            eng.refresh_crl_if_changed(true);
            assert!(eng.crl_loaded(), "symlinked CRL file must be indexed by refresh_crl_if_changed");
            let _ = std::fs::remove_file(dir.join("linked_root.cer"));
        }

        // Remove root -> load_ca_bundle MUST fail startup when loaded_roots == 0!
        std::fs::remove_file(dir.join("nca_gost2022.cer")).unwrap();
        {
            let eng = make_mock_engine(KalkanRuntimeConfig { ca_bundle_dir: Some(dir.clone()), ..Default::default() });
            assert!(eng.load_ca_bundle().is_err(), "CA bundle with zero roots must fail closed");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kalkan_vtable_offsets_and_constants_match_pinned_sdk_header() {
        let ptr_sz = std::mem::size_of::<*const c_void>();
        assert_eq!(std::mem::size_of::<KcFunctionList>(), 29 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_init), 0);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_load_certificate_from_file), 4 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_certificate_get_info), 7 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_validate_certificate), 8 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, verify_data), 13 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, verify_xml), 14 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_cert_from_xml), 15 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_last_error), 17 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_last_error_string), 18 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_xml_finalize), 19 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_finalize), 20 * ptr_sz);
    }

    #[test]
    fn parses_kalkan_date_formats_without_corrupting_tz_or_panicking() {
        // 15.01.2025 10:30:00 +05:00 == 2025-01-15T05:30:00Z == 1736919000
        assert_eq!(parse_kalkan_timestamp("notBefore=15.01.2025 10:30:00 +05:00"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("15.01.2025 10:30:00 ALMT"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("2025.01.15 10:30:00 ALMT"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("2025-01-15T10:30:00 ALMT"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("2025-01-15T05:30:00 UTC"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("2025-01-15T05:30:00Z"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("Jan 15 05:30:00 2025 GMT"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("Jan 15 10:30:00 2025 ALMT"), Some(1_736_919_000));
        assert_eq!(parse_kalkan_timestamp("15.01.2025 10:30:00 FOOBAR"), None);
        assert_eq!(parse_kalkan_timestamp("2025-01-15T10:30:00+99:99"), None);
        assert_eq!(parse_kalkan_timestamp("2025-01-15T10:30:00+05\u{0410}"), None);
        assert_eq!(parse_kalkan_timestamp("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_kalkan_timestamp("notAfter=not-a-date"), None);
    }

    #[test]
    fn validate_out_info_and_ocsp_fallback_fail_closed_on_revoked() {
        assert!(matches!(
            parse_validate_out_info("OCSP status: REVOKED", true),
            Err((KzRejectCode::CertificateRevoked, _))
        ));
        assert!(matches!(
            parse_validate_out_info("OCSP status: UNKNOWN", true),
            Err((KzRejectCode::RevocationCheckFailed, _))
        ));
        assert!(matches!(parse_validate_out_info("", true), Err((KzRejectCode::RevocationCheckFailed, _))));
        assert!(matches!(
            parse_validate_out_info("Certificate status: INVALID", true),
            Err((KzRejectCode::RevocationCheckFailed, _))
        ));
        assert!(matches!(
            parse_validate_out_info("Certificate is NOT valid", true),
            Err((KzRejectCode::RevocationCheckFailed, _))
        ));
        assert!(matches!(
            parse_validate_out_info("Сертификат НЕДЕЙСТВИТЕЛЕН", true),
            Err((KzRejectCode::RevocationCheckFailed, _))
        ));
        assert!(matches!(
            parse_validate_out_info("Статус сертификата: отозван", true),
            Err((KzRejectCode::CertificateRevoked, _))
        ));
        assert!(parse_validate_out_info("Certificate is valid. OCSP status: GOOD", true).is_ok());
        assert!(parse_validate_out_info("Сертификат действителен", true).is_ok());

        // REVOKED / SUSPENDED / EXPIRED / UNTRUSTED / UNKNOWN / bare http URL MUST NEVER trigger CRL fallback!
        assert!(!is_ocsp_transport_error(KzRejectCode::CertificateRevoked, "OCSP status: REVOKED"));
        assert!(!is_ocsp_transport_error(
            KzRejectCode::RevocationCheckFailed,
            "Статус: ОТОЗВАН (http://ocsp.pki.gov.kz)"
        ));
        assert!(!is_ocsp_transport_error(KzRejectCode::RevocationCheckFailed, "Сертификат ПРИОСТАНОВЛЕН"));
        assert!(!is_ocsp_transport_error(
            KzRejectCode::RevocationCheckFailed,
            "http://ocsp.pki.gov.kz returned UNKNOWN"
        ));
        assert!(!is_ocsp_transport_error(KzRejectCode::CertificateExpired, "expired"));
        assert!(!is_ocsp_transport_error(KzRejectCode::UntrustedChain, "unable to get local issuer"));
        assert!(is_ocsp_transport_error(KzRejectCode::RevocationCheckFailed, "OCSP connection timed out"));
        assert!(is_ocsp_transport_error(
            KzRejectCode::RevocationCheckFailed,
            "OCSP responder returned 503 Service Unavailable"
        ));

        assert_eq!(classify_revocation_error("Сертификат ПРИОСТАНОВЛЕН"), KzRejectCode::CertificateRevoked);
        assert_eq!(classify_revocation_error("certificate is not yet valid"), KzRejectCode::CertificateExpired);
        assert_eq!(classify_revocation_error("self signed certificate in chain"), KzRejectCode::UntrustedChain);
    }

    #[test]
    fn key_usage_oid_boundaries_and_enveloped_xml_xsw_defense() {
        assert_eq!(classify_kalkan_key_usage("digitalSignature", "1.3.6.1.5.5.7.3.20"), KzCertUsage::Unknown);
        assert_eq!(classify_kalkan_key_usage("digitalSignature", ""), KzCertUsage::Unknown);
        assert_eq!(classify_kalkan_key_usage("digitalSignature", "1.3.6.1.5.5.7.3.2"), KzCertUsage::Auth);
        assert_eq!(
            classify_kalkan_key_usage("digitalSignature, nonRepudiation", "1.3.6.1.5.5.7.3.2"),
            KzCertUsage::AuthAndSign
        );

        let good_xml = r#"<doc><payload>1</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"#;
        assert!(validate_enveloped_xml_structure(good_xml).is_ok());

        let xsw_nested = r#"<doc><wrapper><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></wrapper></doc>"#;
        assert!(validate_enveloped_xml_structure(xsw_nested).is_err());

        let xsw_wrong_uri = r##"<doc><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#other"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"##;
        assert!(validate_enveloped_xml_structure(xsw_wrong_uri).is_err());

        let xsw_missing_uri = r#"<doc><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"#;
        assert!(validate_enveloped_xml_structure(xsw_missing_uri).is_err());

        let xsw_empty_id = r##"<doc Id=""><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"##;
        assert!(validate_enveloped_xml_structure(xsw_empty_id).is_err());

        let good_id_c14n = r##"<doc Id="root1"><payload>1</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#root1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"##;
        assert!(validate_enveloped_xml_structure(good_id_c14n).is_ok());

        let xsw_dup_id = r##"<doc Id="root1"><evil/><nested><doc Id="root1"><good/></doc></nested><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#root1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"##;
        assert!(validate_enveloped_xml_structure(xsw_dup_id).is_err());

        let xsw_xpath = r#"<doc><payload>1</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>self::none</ds:XPath></ds:Transform></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>"#;
        assert!(validate_enveloped_xml_structure(xsw_xpath).is_err());
    }

    #[test]
    fn parses_subject_dn_with_prefix_hex_escapes_and_conflict_detection() {
        let (iin_cyr, _, name_cyr, _, conflict_cyr) =
            parse_subject_dn_fields("CN=ИВАНОВ ИВАН,SERIALNUMBER=IIN900101300123");
        assert!(!conflict_cyr);
        assert_eq!(iin_cyr.as_deref(), Some("900101300123"));
        assert_eq!(name_cyr, "ИВАНОВ ИВАН");
        let (iin, bin, name, org, conflict) = parse_subject_dn_fields(
            r#"subject=/C=KZ/O=ТОО "РОМАШКА", БЦ/CN=ИВАНОВ ИВАН/G=ИВАНОВИЧ/SERIALNUMBER=IIN900101300123/OU=BIN240540001234"#,
        );
        assert!(!conflict);
        assert_eq!(iin.as_deref(), Some("900101300123"));
        assert_eq!(bin.as_deref(), Some("240540001234"));
        assert_eq!(name, "ИВАНОВ ИВАН ИВАНОВИЧ");
        assert_eq!(org.as_deref(), Some(r#"ТОО "РОМАШКА", БЦ"#));

        let (iin2, _, name2, _, conflict2) =
            parse_subject_dn_fields(r#"CN=\D0\98\D0\92\D0\90\D0\9D,SERIALNUMBER=IIN900101300123"#);
        assert!(!conflict2);
        assert_eq!(name2, "ИВАН");
        assert_eq!(iin2.as_deref(), Some("900101300123"));

        let (iin_dup, _, _, _, conflict_dup) =
            parse_subject_dn_fields("SERIALNUMBER=IIN900101300123,SERIALNUMBER=IIN910515400231");
        assert!(conflict_dup);
        assert!(iin_dup.is_none());
    }

    #[test]
    fn engine_active_guard_enforces_singleton() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        let g1 = EngineActiveGuard::acquire().expect("first guard acquisition must succeed");
        assert!(EngineActiveGuard::acquire().is_err(), "second concurrent guard acquisition must fail");
        drop(g1);
        let g2 = EngineActiveGuard::acquire().expect("guard must be released after drop");
        drop(g2);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn failed_library_load_releases_singleton_guard() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        let bad_cfg = KalkanRuntimeConfig {
            library_path: PathBuf::from("/nonexistent/libkalkancryptwr-64.so"),
            ..Default::default()
        };
        assert!(KalkanEngine::load(bad_cfg).is_err());

        let g2 = EngineActiveGuard::acquire().expect("guard must be released after failed load");
        assert!(EngineActiveGuard::acquire().is_err());
        drop(g2);
    }
}
