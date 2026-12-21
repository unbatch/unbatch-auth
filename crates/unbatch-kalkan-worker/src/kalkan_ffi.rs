//! Isolated FFI binding to the official Kazakhstan NCA RK `KalkanCrypt` shared library
//! (`libkalkancryptwr-64.so` on Linux `x86_64`).
//!
//! Pinned ABI: NCA RK `KalkanCrypt` C SDK 2.x 29-slot `stKCFunctionsType` vtable with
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

use libloading::{Library, Symbol};
use subtle::ConstantTimeEq;
use unbatch_auth::__kz_parse::{
    KzParseError, X509CaRole, ber_to_der, civil_to_unix_secs, classify_x509_ca_role, decode_cms_base64,
    inspect_cms_signed_data, parse_nca_subject_dn, validate_enveloped_xml_structure,
};

use crate::protocol::{KzCertUsage, KzKeyUsagePolicy, KzRejectCode, KzVerifiedCert, RevocationMode};

// ── Official KalkanCrypt.h constants ────────────────────────────────────────

const KCR_BUFFER_TOO_SMALL: c_ulong = 0x08F0_0005;
const KCR_NOTSATOKEN: c_ulong = 0x08F0_004A;

// Keystore storage types (`KC_LoadKeyStore` storage argument)
const KCST_PKCS12: c_int = 0x0000_0001;

// Certificate store types (`X509LoadCertificateFromFile` certType argument)
const KC_CERT_CA: c_int = 0x0000_0201;
const KC_CERT_INTERMEDIATE: c_int = 0x0000_0202;

// Certificate validation modes (`X509ValidateCertificate` validType argument)
const KC_USE_NOTHING: c_int = 0x0000_0401;
const KC_USE_CRL: c_int = 0x0000_0402;
const KC_USE_OCSP: c_int = 0x0000_0404;

// KALKANCRYPTCOM_FLAGS (`SignData` / `SignXML` / `VerifyData` / `KC_GetTimeFromSig` flags argument)
pub(crate) const KC_SIGN_CMS: c_int = 0x0000_0002;
pub(crate) const KC_IN_DER: c_int = 0x0000_0008;
const KC_DETACHED_DATA: c_int = 0x0000_0040;
const KC_WITH_TIMESTAMP: c_int = 0x0000_0100;
const KC_OUT_DER: c_int = 0x0000_0400;

// `X509CertificateGetInfo` property IDs (official KalkanCrypt.h values)
const KC_CERTPROP_ISSUER_COMMONNAME: c_int = 0x0000_0806;
const KC_CERTPROP_NOTBEFORE: c_int = 0x0000_0813;
const KC_CERTPROP_NOTAFTER: c_int = 0x0000_0814;
const KC_CERTPROP_KEY_USAGE: c_int = 0x0000_0815;
const KC_CERTPROP_EXT_KEY_USAGE: c_int = 0x0000_0816;
const KC_CERTPROP_CERT_SN: c_int = 0x0000_0819;
const KC_CERTPROP_SUBJECT_DN: c_int = 0x0000_081B;

pub(crate) const MAX_DECODED_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum raw input size for server-side `sign_cms` / `sign_xml` (1,408 KiB), guaranteeing headroom
/// for 4/3 Base64 expansion, CMS/XML signature envelope, TSA token, and JSON framing inside 2 MiB.
pub(crate) const MAX_SIGN_INPUT_BYTES: usize = 1_408 * 1024;
const OUT_META_BUF_BYTES: usize = 65_536;
const MAX_RETRY_META_BUF_BYTES: usize = 262_144;
const OUT_DATA_BUF_CINT: c_int = 2 * 1024 * 1024;
const OUT_META_BUF_CINT: c_int = 65_536;
const CRL_RESCAN_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CA_FILE_BYTES: usize = 512 * 1024;
const MAX_CRL_FILES: usize = 32;
const MAX_CRL_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PASSWORD_FILE_BYTES: usize = 4096;

/// Overwrites `buf` with zeros using volatile writes and a compiler fence so the compiler
/// cannot optimize away scrubbing of key passwords or C-string credential buffers.
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference to one byte.
        unsafe { std::ptr::write_volatile(&raw mut *b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Zeroizing byte buffer for key passwords loaded from worker-local files.
/// Never prints secret contents in `Debug` output and scrubs heap memory on drop.
pub struct SecretPassword(Vec<u8>);

impl std::fmt::Debug for SecretPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretPassword(<redacted>)")
    }
}

impl SecretPassword {
    /// Reads a key password from a worker-local regular file with a strict 4 KiB size bound,
    /// re-validating the opened file descriptor (`fstat`), using a single pre-allocated zeroizing
    /// buffer (no heap reallocations), stripping trailing ASCII `\r`/`\n` in-place, and rejecting
    /// empty or interior-NUL passwords.
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        use std::io::Read as _;

        // Pre-open regular-file check avoids blocking on a FIFO/named pipe.
        let pre_meta = std::fs::metadata(path)
            .map_err(|e| format!("failed to stat signing password file {}: {e}", path.display()))?;
        if !pre_meta.is_file() {
            return Err(format!("signing password file {} is not a regular file", path.display()));
        }

        let mut file = std::fs::File::open(path)
            .map_err(|e| format!("failed to open signing password file {}: {e}", path.display()))?;
        // Re-validate on the opened descriptor (`fstat`) to eliminate stat/open TOCTOU.
        let fmeta =
            file.metadata().map_err(|e| format!("failed to fstat signing password file {}: {e}", path.display()))?;
        if !fmeta.is_file() {
            return Err(format!("signing password file {} is not a regular file", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fmeta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{mode:03o}"),
                    "signing password file is accessible to group/others; chmod 0600 recommended"
                );
            }
        }

        // Fixed single allocation owned by `SecretPassword` from the start so heap reallocations
        // never copy secret bytes and `Drop` scrubs every byte even on partial I/O failure.
        let mut secret = Self(vec![0u8; MAX_PASSWORD_FILE_BYTES + 1]);
        let mut total = 0usize;
        while total < secret.0.len() {
            match file.read(&mut secret.0[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(format!("failed to read signing password file {}: {e}", path.display()));
                }
            }
        }
        if total > MAX_PASSWORD_FILE_BYTES {
            return Err(format!(
                "signing password file {} exceeds {MAX_PASSWORD_FILE_BYTES}-byte limit",
                path.display()
            ));
        }
        secret.0.truncate(total);
        while secret.0.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            let last_idx = secret.0.len() - 1;
            zeroize_bytes(&mut secret.0[last_idx..]);
            secret.0.pop();
        }
        if secret.0.is_empty() {
            return Err(format!("signing password file {} is empty", path.display()));
        }
        if secret.0.contains(&0) {
            return Err(format!("signing password file {} contains interior NUL byte", path.display()));
        }
        Ok(secret)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretPassword {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Process-global singleton guard: `KalkanCrypt` initializes global `OpenSSL`/`XMLSec` state,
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

type KcLoadKeyStoreFn = unsafe extern "C" fn(
    storage: c_int,
    password: *const c_char,
    pass_len: c_int,
    container: *const c_char,
    container_len: c_int,
    alias: *const c_char,
) -> c_ulong;

type KcSignDataFn = unsafe extern "C" fn(
    alias: *const c_char,
    flags: c_int,
    in_data: *const c_char,
    in_data_len: c_int,
    in_sign: *mut c_uchar,
    in_sign_len: c_int,
    out_sign: *mut c_uchar,
    out_sign_len: *mut c_int,
) -> c_ulong;

type KcSignXmlFn = unsafe extern "C" fn(
    alias: *const c_char,
    flags: c_int,
    in_data: *const c_char,
    in_data_len: c_int,
    out_sign: *mut c_uchar,
    out_sign_len: *mut c_int,
    sign_node_id: *const c_char,
    parent_sign_node: *const c_char,
    parent_namespace: *const c_char,
) -> c_ulong;

type KcTsaSetUrlFn = unsafe extern "C" fn(tsa_url: *const c_char);

type KcGetTimeFromSigFn = unsafe extern "C" fn(
    in_data: *const c_char,
    in_data_len: c_int,
    flags: c_int,
    in_sig_id: c_int,
    out_date_time: *mut c_longlong,
) -> c_ulong;

// NCA RK `libkalkancryptwr-64.so` targets 64-bit Linux where `time_t` is 64-bit signed (`c_longlong`).
const _: () = assert!(std::mem::size_of::<c_longlong>() == 8);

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

/// Complete 29-slot `stKCFunctionsType` C vtable layout matching official NCA RK `KalkanCrypt` SDK 2.x `KalkanCrypt.h`.
#[repr(C)]
struct KcFunctionList {
    // 0
    kc_init: Option<unsafe extern "C" fn() -> c_ulong>,
    // 1
    kc_get_tokens: *const c_void,
    // 2
    kc_get_certificates_list: *const c_void,
    // 3: unsigned long (*KC_LoadKeyStore)(int storage, char *password, int passLen, char *container, int containerLen, char *alias)
    kc_load_keystore: Option<KcLoadKeyStoreFn>,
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
    // 11: unsigned long (*SignData)(char *alias, int flags, char *inData, int inDataLength, unsigned char *inSign, int inSignLen, unsigned char *outSign, int *outSignLength)
    sign_data: Option<KcSignDataFn>,
    // 12: unsigned long (*SignXML)(char *alias, int flags, char *inData, int inDataLength, unsigned char *outSign, int *outSignLength, char *signNodeId, char *parentSignNode, char *parentNameSpace)
    sign_xml: Option<KcSignXmlFn>,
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
    // 21: void (*KC_TSASetUrl)(char *tsaurl)
    kc_tsa_set_url: Option<KcTsaSetUrlFn>,
    // 22: unsigned long (*KC_GetTimeFromSig)(char *inData, int inDataLength, int flags, int inSigId, time_t *outDateTime)
    kc_get_time_from_sig: Option<KcGetTimeFromSigFn>,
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

/// Opt-in server-side signing configuration loaded exclusively from worker-local environment variables.
/// Private keys (`.p12`) and key passwords MUST NEVER be transmitted over IPC.
#[derive(Debug, Clone, Default)]
pub struct KalkanSigningConfig {
    pub enabled: bool,
    pub key_path: Option<PathBuf>,
    pub key_password_file: Option<PathBuf>,
    pub key_alias: Option<String>,
    pub tsa_url: Option<String>,
}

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
    /// Worker-local signing keystore & TSA configuration (disabled by default).
    pub signing: KalkanSigningConfig,
}

impl Default for KalkanRuntimeConfig {
    fn default() -> Self {
        Self {
            library_path: PathBuf::from("libkalkancryptwr-64.so"),
            ca_bundle_dir: None,
            crl_dir: None,
            ocsp_url: "http://ocsp.pki.gov.kz".to_owned(),
            allow_disabled_revocation: false,
            signing: KalkanSigningConfig::default(),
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

impl From<KzParseError> for KalkanError {
    fn from(err: KzParseError) -> Self {
        match err {
            KzParseError::MalformedInput(reason) => Self::Rejected { code: KzRejectCode::MalformedInput, reason },
            KzParseError::InvalidIinBin(reason) => Self::Rejected { code: KzRejectCode::InvalidIinBin, reason },
        }
    }
}

/// Active `KalkanCrypt` engine wrapping a loaded `libkalkancryptwr-64.so` instance.
///
/// Intentionally `!Send` and `!Sync` (contains raw pointer `*const KcFunctionList`);
/// MUST be created and driven exclusively on one dedicated OS thread.
///
/// Field drop order invariant: `KalkanEngine::drop` calls `KC_XMLFinalize`/`KC_Finalize` first,
/// then `lib` unloads the shared library, and finally `_active_guard` releases `ENGINE_ACTIVE`.
pub struct KalkanEngine {
    lib: Option<Library>,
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
    /// Loaded signing key alias (empty string selects default alias in the loaded PKCS#12 store).
    signing_alias: CString,
    signing_ready: bool,
    tsa_configured: bool,
    #[cfg(test)]
    now_unix_override: Option<i64>,
    _active_guard: EngineActiveGuard,
}

impl KalkanEngine {
    /// Dynamically opens `libkalkancryptwr-64.so`, validates all required vtable slots,
    /// initializes `KalkanCrypt`, and loads local NCA RK root/intermediate certificates.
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
        engine.configure_signing_from_config()?;
        Ok(engine)
    }

    fn configure_signing_from_config(&mut self) -> Result<(), KalkanError> {
        let signing = self.config.signing.clone();
        if let Some(tsa_url) = signing.tsa_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            self.set_tsa_url(tsa_url).map_err(KalkanError::load_failed)?;
            tracing::info!(tsa_url, "configured KalkanCrypt TSA URL");
        }
        if !signing.enabled {
            return Ok(());
        }
        let key_path = signing.key_path.as_deref().ok_or_else(|| {
            KalkanError::load_failed("UNBATCH_KALKAN_SIGN_ENABLED=1 requires UNBATCH_KALKAN_SIGN_KEY_PATH")
        })?;
        let key_meta = std::fs::metadata(key_path).map_err(|e| {
            KalkanError::load_failed_with_source(format!("cannot stat signing keystore {}", key_path.display()), e)
        })?;
        if !key_meta.is_file() {
            return Err(KalkanError::load_failed(format!(
                "signing keystore {} is not a regular file",
                key_path.display()
            )));
        }
        let password_file = signing.key_password_file.as_deref().ok_or_else(|| {
            KalkanError::load_failed("UNBATCH_KALKAN_SIGN_ENABLED=1 requires UNBATCH_KALKAN_SIGN_KEY_PASSWORD_FILE")
        })?;
        let password = SecretPassword::from_file(password_file).map_err(KalkanError::load_failed)?;
        self.load_pkcs12_keystore(key_path, password.as_bytes(), signing.key_alias.as_deref())
            .map_err(KalkanError::load_failed)?;
        drop(password);
        tracing::info!(key_path = %key_path.display(), "loaded worker-local PKCS#12 signing keystore");
        Ok(())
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
            lib,
            fns,
            config,
            crl_files: Vec::new(),
            last_crl_scan: None,
            scratch_out_data: vec![0u8; MAX_DECODED_INPUT_BYTES],
            scratch_out_info: vec![0u8; OUT_META_BUF_BYTES],
            scratch_out_cert: vec![0u8; OUT_META_BUF_BYTES],
            scratch_val_resp: vec![0u8; OUT_META_BUF_BYTES],
            signing_alias: CString::default(),
            signing_ready: false,
            tsa_configured: false,
            #[cfg(test)]
            now_unix_override: None,
            _active_guard: active_guard,
        }
    }

    fn vtable(&self) -> &KcFunctionList {
        // SAFETY: `self.fns` was validated non-null and aligned during construction, points to
        // static vtable storage inside `self.lib` (or `'static` mock vtable in unit tests), and
        // `self.lib` is dropped after `KalkanEngine::drop`.
        unsafe { &*self.fns }
    }

    #[cfg_attr(not(test), expect(clippy::unused_self, reason = "uses self.now_unix_override under cfg(test)"))]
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

    pub fn crl_count(&self) -> usize {
        self.crl_files.len()
    }

    pub fn signing_ready(&self) -> bool {
        self.signing_ready
    }

    pub fn tsa_configured(&self) -> bool {
        self.tsa_configured
    }

    /// Loads a worker-local PKCS#12 keystore (`.p12`) into `KalkanCrypt` via `KC_LoadKeyStore`.
    /// Validates all C string inputs for interior NUL bytes and zeroizes the temporary C password
    /// buffer immediately after the FFI call returns.
    pub fn load_pkcs12_keystore(
        &mut self,
        path: &std::path::Path,
        password: &[u8],
        alias: Option<&str>,
    ) -> Result<(), String> {
        let load_fn = self.vtable().kc_load_keystore.ok_or_else(|| "KC_LoadKeyStore symbol missing".to_owned())?;
        if path.as_os_str().is_empty() {
            return Err("keystore path cannot be empty".to_owned());
        }
        let c_path = path_to_cstring(path).ok_or_else(|| "keystore path contains interior NUL byte".to_owned())?;
        let container_len =
            c_int::try_from(c_path.to_bytes().len()).map_err(|_| "keystore path exceeds c_int length".to_owned())?;
        if password.is_empty() {
            return Err("keystore password cannot be empty".to_owned());
        }
        if password.contains(&0) {
            return Err("keystore password contains interior NUL byte".to_owned());
        }
        let pass_len =
            c_int::try_from(password.len()).map_err(|_| "keystore password exceeds c_int length".to_owned())?;
        let alias_str = alias.map_or("", str::trim);
        let c_alias = CString::new(alias_str).map_err(|_| "keystore alias contains interior NUL byte".to_owned())?;

        let mut pass_buf = Vec::with_capacity(password.len() + 1);
        pass_buf.extend_from_slice(password);
        pass_buf.push(0);
        let pass_guard = DropGuard::new(pass_buf, |mut buf| zeroize_bytes(&mut buf));

        // SAFETY: `pass_guard`, `c_path`, and `c_alias` are valid NUL-terminated buffers matching
        // `pass_len` and `container_len`; `KC_LoadKeyStore` runs exclusively on the dedicated engine thread.
        let rc = unsafe {
            load_fn(
                KCST_PKCS12,
                pass_guard.as_ptr().cast::<c_char>(),
                pass_len,
                c_path.as_ptr(),
                container_len,
                c_alias.as_ptr(),
            )
        };
        drop(pass_guard);

        if rc != 0 {
            return Err(format!("KC_LoadKeyStore failed (rc=0x{rc:08x}): {}", self.last_error_string()));
        }
        self.signing_alias = c_alias;
        self.signing_ready = true;
        Ok(())
    }

    /// Configures the Timestamp Authority (TSA) URL in `KalkanCrypt` via `KC_TSASetUrl`.
    pub fn set_tsa_url(&mut self, url: &str) -> Result<(), String> {
        let tsa_fn = self.vtable().kc_tsa_set_url.ok_or_else(|| "KC_TSASetUrl symbol missing".to_owned())?;
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err("TSA URL cannot be empty".to_owned());
        }
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err("TSA URL must start with http:// or https://".to_owned());
        }
        let c_url = CString::new(trimmed).map_err(|_| "TSA URL contains interior NUL byte".to_owned())?;
        // SAFETY: `c_url` is a valid NUL-terminated C string; `KC_TSASetUrl` copies/stores the URL
        // on the dedicated engine thread.
        unsafe { tsa_fn(c_url.as_ptr()) };
        self.tsa_configured = true;
        Ok(())
    }

    /// Creates a DER-encoded CMS signature using the pre-loaded keystore (`SignData`).
    pub fn sign_cms(&mut self, payload: &[u8], detached: bool, with_timestamp: bool) -> Result<Vec<u8>, String> {
        if !self.signing_ready {
            return Err("server-side signing is not enabled or keystore is not loaded".to_owned());
        }
        if with_timestamp && !self.tsa_configured {
            return Err("TSA URL is not configured (set UNBATCH_KALKAN_TSA_URL)".to_owned());
        }
        if payload.is_empty() {
            return Err("CMS signing payload cannot be empty".to_owned());
        }
        if payload.len() > MAX_SIGN_INPUT_BYTES {
            return Err(format!("CMS signing payload exceeds {MAX_SIGN_INPUT_BYTES}-byte cap"));
        }
        let payload_len =
            c_int::try_from(payload.len()).map_err(|_| "CMS signing payload exceeds c_int length".to_owned())?;
        let sign_fn = self.vtable().sign_data.ok_or_else(|| "SignData symbol missing".to_owned())?;

        let mut flags = KC_SIGN_CMS | KC_OUT_DER;
        if detached {
            flags |= KC_DETACHED_DATA;
        }
        if with_timestamp {
            flags |= KC_WITH_TIMESTAMP;
        }

        self.scratch_out_data.fill(0);
        let mut out_len = OUT_DATA_BUF_CINT;
        let mut in_sign_dummy = [0u8; 1];

        // SAFETY: `self.signing_alias` is NUL-terminated; `payload` is valid for `payload_len` bytes;
        // `in_sign_dummy` is non-null with `in_sign_len = 0`; `scratch_out_data` is distinct and
        // writable for `OUT_DATA_BUF_CINT` (2 MiB) bytes matching `out_len`.
        let rc = unsafe {
            sign_fn(
                self.signing_alias.as_ptr(),
                flags,
                payload.as_ptr().cast::<c_char>(),
                payload_len,
                in_sign_dummy.as_mut_ptr(),
                0,
                self.scratch_out_data.as_mut_ptr(),
                &raw mut out_len,
            )
        };
        if rc != 0 {
            return Err(format!("SignData failed (rc=0x{rc:08x}): {}", self.last_error_string()));
        }
        let out_len_usize = usize::try_from(out_len).unwrap_or(0);
        if out_len <= 0 || out_len_usize > self.scratch_out_data.len() {
            return Err(format!("SignData returned invalid output length {out_len}"));
        }
        Ok(self.scratch_out_data[..out_len_usize].to_vec())
    }

    /// Creates an `XMLDSig` signature using the pre-loaded keystore (`SignXML`).
    pub fn sign_xml(
        &mut self,
        xml: &str,
        sign_node_id: Option<&str>,
        parent_sign_node: Option<&str>,
        parent_namespace: Option<&str>,
        with_timestamp: bool,
    ) -> Result<String, String> {
        if !self.signing_ready {
            return Err("server-side signing is not enabled or keystore is not loaded".to_owned());
        }
        if with_timestamp && !self.tsa_configured {
            return Err("TSA URL is not configured (set UNBATCH_KALKAN_TSA_URL)".to_owned());
        }
        if xml.is_empty() {
            return Err("XML signing payload cannot be empty".to_owned());
        }
        if xml.len() > MAX_SIGN_INPUT_BYTES {
            return Err(format!("XML signing payload exceeds {MAX_SIGN_INPUT_BYTES}-byte cap"));
        }
        let xml_c = CString::new(xml).map_err(|_| "XML signing payload contains interior NUL byte".to_owned())?;
        let xml_len = c_int::try_from(xml_c.to_bytes().len())
            .map_err(|_| "XML signing payload exceeds c_int length".to_owned())?;
        let node_id_c = CString::new(sign_node_id.unwrap_or(""))
            .map_err(|_| "sign_node_id contains interior NUL byte".to_owned())?;
        let parent_node_c = CString::new(parent_sign_node.unwrap_or(""))
            .map_err(|_| "parent_sign_node contains interior NUL byte".to_owned())?;
        let parent_ns_c = CString::new(parent_namespace.unwrap_or(""))
            .map_err(|_| "parent_namespace contains interior NUL byte".to_owned())?;

        let vt = self.vtable();
        let sign_xml_fn = vt.sign_xml.ok_or_else(|| "SignXML symbol missing".to_owned())?;
        let xml_finalize_fn = vt.kc_xml_finalize;

        self.scratch_out_data.fill(0);
        let mut out_len = OUT_DATA_BUF_CINT;
        let flags = if with_timestamp { KC_WITH_TIMESTAMP } else { 0 };

        let _xml_guard = DropGuard::new(xml_finalize_fn, |fin| {
            if let Some(f) = fin {
                // SAFETY: `KC_XMLFinalize` takes no arguments, is idempotent in KalkanCrypt SDK 2.x,
                // and cleans up XMLSec state initialized by `SignXML`.
                unsafe {
                    let _ = f();
                }
            }
        });

        // SAFETY: All C string inputs are NUL-terminated; `xml_len` matches `xml_c.to_bytes().len()`;
        // `scratch_out_data` is distinct and writable for `OUT_DATA_BUF_CINT` (2 MiB) bytes.
        let rc = unsafe {
            sign_xml_fn(
                self.signing_alias.as_ptr(),
                flags,
                xml_c.as_ptr(),
                xml_len,
                self.scratch_out_data.as_mut_ptr(),
                &raw mut out_len,
                node_id_c.as_ptr(),
                parent_node_c.as_ptr(),
                parent_ns_c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!("SignXML failed (rc=0x{rc:08x}): {}", self.last_error_string()));
        }
        let out_len_usize = usize::try_from(out_len).unwrap_or(0);
        if out_len <= 0 || out_len_usize > self.scratch_out_data.len() {
            return Err(format!("SignXML returned invalid output length {out_len}"));
        }
        let raw_slice = &self.scratch_out_data[..out_len_usize];
        let trimmed_bytes = match raw_slice.iter().position(|&b| b == 0) {
            Some(nul_pos) => &raw_slice[..nul_pos],
            None => raw_slice,
        };
        let signed = std::str::from_utf8(trimmed_bytes)
            .map_err(|e| format!("SignXML returned non-UTF-8 output: {e}"))?
            .to_owned();
        if signed.trim().is_empty() {
            return Err("SignXML returned empty signed XML".to_owned());
        }
        Ok(signed)
    }

    /// Extracts the signing timestamp (Unix seconds) from a CMS or XML signature via `KC_GetTimeFromSig`.
    /// Returns `Ok(None)` when the signature has no embedded TSA token (`KCR_NOTSATOKEN` or `out_time <= 0`).
    ///
    /// For non-DER inputs (such as XML or PEM signatures where `(flags & KC_IN_DER) == 0`), `sig` is
    /// validated against interior NUL bytes and copied into a NUL-terminated `CString`. When
    /// `(flags & KC_SIGN_CMS) == 0`, a `DropGuard` invokes `KC_XMLFinalize` on exit to clean up `XMLSec` state.
    pub fn get_time_from_sig(&mut self, sig: &[u8], flags: c_int) -> Result<Option<i64>, String> {
        if sig.is_empty() {
            return Err("signature buffer cannot be empty".to_owned());
        }
        if sig.len() > MAX_DECODED_INPUT_BYTES {
            return Err(format!("signature buffer exceeds {MAX_DECODED_INPUT_BYTES}-byte cap"));
        }
        let vt = self.vtable();
        let time_fn = vt.kc_get_time_from_sig.ok_or_else(|| "KC_GetTimeFromSig symbol missing".to_owned())?;
        let xml_finalize_fn = if (flags & KC_SIGN_CMS) == 0 { vt.kc_xml_finalize } else { None };

        // Prepare NUL-terminated CString for non-DER inputs (XML/PEM) before arming XML finalize guard.
        let owned_c_sig = if (flags & KC_IN_DER) == 0 {
            Some(CString::new(sig).map_err(|_| "non-DER signature buffer contains interior NUL byte".to_owned())?)
        } else {
            None
        };
        let (sig_ptr, sig_byte_len) = match &owned_c_sig {
            Some(c_sig) => (c_sig.as_ptr(), c_sig.to_bytes().len()),
            None => (sig.as_ptr().cast::<c_char>(), sig.len()),
        };
        let sig_len = c_int::try_from(sig_byte_len).map_err(|_| "signature buffer exceeds c_int length".to_owned())?;

        let _xml_guard = DropGuard::new(xml_finalize_fn, |fin| {
            if let Some(f) = fin {
                // SAFETY: `KC_XMLFinalize` takes no arguments, is idempotent in KalkanCrypt SDK 2.x,
                // and cleans up XMLSec state initialized when parsing XML signatures.
                unsafe {
                    let _ = f();
                }
            }
        });

        let mut out_time: c_longlong = 0;
        // SAFETY: `sig_ptr` is readable for `sig_len` bytes (and NUL-terminated when non-DER) and
        // `&raw mut out_time` is a valid, aligned 64-bit out-pointer for `time_t`.
        let rc = unsafe { time_fn(sig_ptr, sig_len, flags, 1, &raw mut out_time) };
        if rc == KCR_NOTSATOKEN {
            return Ok(None);
        }
        if rc != 0 {
            return Err(format!("KC_GetTimeFromSig failed (rc=0x{rc:08x}): {}", self.last_error_string()));
        }
        if out_time <= 0 {
            return Ok(None);
        }
        Ok(Some(out_time))
    }

    /// Atomically replaces the indexed offline `.crl` file list after validating every supplied path
    /// (count cap, regular file, non-empty size bound, DER/PEM CRL magic header).
    /// If any check fails, the existing CRL index remains untouched.
    pub fn reload_crls(&mut self, crl_paths: &[PathBuf]) -> Result<usize, String> {
        if crl_paths.len() > MAX_CRL_FILES {
            return Err(format!("CRL file count {} exceeds maximum {MAX_CRL_FILES}", crl_paths.len()));
        }
        let mut next: Vec<(PathBuf, SystemTime)> = Vec::with_capacity(crl_paths.len());
        for path in crl_paths {
            let mtime = validate_crl_file(path)?;
            next.push((path.clone(), mtime));
        }
        // Sort newest mtime first, breaking ties deterministically by path.
        next.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let count = next.len();
        self.crl_files = next;
        self.last_crl_scan = Some(Instant::now());
        tracing::info!(count, "reloaded offline CRL index");
        Ok(count)
    }

    /// Scans the configured `crl_dir` and atomically reloads all regular `.crl` files.
    /// Propagates directory/symlink/format errors and refuses to wipe a non-empty active CRL index
    /// with an empty scan, preserving the last known-good CRL list atomically on any failure.
    pub fn reload_crls_from_dir(&mut self) -> Result<usize, String> {
        let dir = self.config.crl_dir.clone().ok_or_else(|| "UNBATCH_KALKAN_CRL_DIR is not configured".to_owned())?;
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("failed to read CRL directory {}: {e}", dir.display()))?;
        let mut paths = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("failed to read directory entry in {}: {e}", dir.display()))?;
            let path = entry.path();
            if !path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("crl")) {
                continue;
            }
            paths.push(path);
        }
        if paths.is_empty() && !self.crl_files.is_empty() {
            return Err(format!(
                "refusing to replace {} active offline CRL(s) with empty scan of {}",
                self.crl_files.len(),
                dir.display()
            ));
        }
        self.reload_crls(&paths)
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

    /// Scans `crl_dir` for all valid `.crl` files (supporting simultaneous GOST + RSA + delta CRLs),
    /// ignoring `.tmp`/`.part` staging files and preserving the last known-good CRL index on any
    /// directory/format error. Throttled unless `force`.
    pub fn refresh_crl_if_changed(&mut self, force: bool) {
        let Some(dir) = self.config.crl_dir.clone() else {
            if self.lib.is_some() {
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

        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(dir = %dir.display(), error = %err, "failed to read crl_dir; preserving existing CRL index");
                return;
            }
        };

        let mut found: Vec<(PathBuf, SystemTime)> = Vec::new();
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    tracing::warn!(dir = %dir.display(), error = %err, "failed to read crl_dir entry; preserving existing CRL index");
                    return;
                }
            };
            let path = entry.path();
            if !path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("crl")) {
                continue;
            }
            if found.len() >= MAX_CRL_FILES {
                tracing::warn!(dir = %dir.display(), limit = MAX_CRL_FILES, "crl_dir exceeds MAX_CRL_FILES; preserving existing CRL index");
                return;
            }
            match validate_crl_file(&path) {
                Ok(mtime) => found.push((path, mtime)),
                Err(reason) => {
                    tracing::warn!(path = %path.display(), reason, "invalid CRL file in crl_dir; preserving existing CRL index");
                    return;
                }
            }
        }
        if found.is_empty() && !self.crl_files.is_empty() {
            tracing::warn!(dir = %dir.display(), "crl_dir scan returned 0 CRLs while index is non-empty; preserving existing CRL index");
            return;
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

    #[expect(
        clippy::too_many_lines,
        reason = "sequential CMS canonicalization, FFI VerifyData, validation, and cert extraction"
    )]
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
        let raw_cms = decode_cms_base64(cms_base64).map_err(|e| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: format!("invalid cms_base64: {e}"),
        })?;
        let expected_bytes = decode_cms_base64(expected_payload_b64).map_err(|e| KalkanError::Rejected {
            code: KzRejectCode::MalformedInput,
            reason: format!("invalid expected_payload_b64: {e}"),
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
            self.cert_prop(cert_pem_c, KC_CERTPROP_CERT_SN).map_or_else(String::new, |s| strip_prop_prefix(&s));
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
            // SAFETY: `self.lib` (if loaded) is still alive during `Drop::drop`, `KC_XMLFinalize`
            // takes no arguments and is idempotent when called after `VerifyXML` or without XML init.
            unsafe {
                let _ = xml_fin();
            }
        }
        if let Some(fin) = fin {
            // SAFETY: `self.lib` (if loaded) is still alive during `Drop::drop`, and `KC_Finalize`
            // tears down global KalkanCrypt state before `self.lib` is dropped and `_active_guard`
            // releases `ENGINE_ACTIVE`.
            unsafe {
                fin();
            }
        }
    }
}

// ── Utilities ───────────────────────────────────────────────────────────────

/// Validates that `path` is a readable regular file (following symlinks for Kubernetes `ConfigMap`
/// mounts), non-empty, `<= MAX_CRL_FILE_BYTES`, and begins with either a DER ASN.1 `SEQUENCE`
/// (`0x30`) or PEM `-----BEGIN X509 CRL-----` header.
fn validate_crl_file(path: &std::path::Path) -> Result<SystemTime, String> {
    use std::io::Read as _;

    if path_to_cstring(path).is_none() {
        return Err(format!("CRL path contains interior NUL byte: {}", path.display()));
    }
    let pre_meta = std::fs::metadata(path).map_err(|e| format!("failed to stat CRL file {}: {e}", path.display()))?;
    if !pre_meta.is_file() {
        return Err(format!("CRL path {} is not a regular file", path.display()));
    }
    let mut file = std::fs::File::open(path).map_err(|e| format!("failed to open CRL file {}: {e}", path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("failed to fstat CRL file {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("CRL path {} is not a regular file", path.display()));
    }
    let len = fmeta.len();
    if len == 0 {
        return Err(format!("CRL file {} is empty", path.display()));
    }
    if len > MAX_CRL_FILE_BYTES {
        return Err(format!("CRL file {} ({len} bytes) exceeds {MAX_CRL_FILE_BYTES}-byte limit", path.display()));
    }
    let mut head = [0u8; 64];
    let n = file.read(&mut head).map_err(|e| format!("failed to read CRL header {}: {e}", path.display()))?;
    let prefix = &head[..n];
    let is_der = prefix.first() == Some(&0x30);
    let trimmed = prefix.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(prefix);
    let trimmed_ws = trimmed.trim_ascii_start();
    let is_pem = trimmed_ws.starts_with(b"-----BEGIN X509 CRL-----");
    if !is_der && !is_pem {
        return Err(format!("CRL file {} is neither DER ASN.1 SEQUENCE nor PEM X509 CRL", path.display()));
    }
    fmeta.modified().map_err(|e| format!("failed to read mtime for CRL file {}: {e}", path.display()))
}

#[cfg(unix)]
fn path_to_cstring(path: &std::path::Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

#[cfg(not(unix))]
fn path_to_cstring(path: &std::path::Path) -> Option<CString> {
    CString::new(path.to_string_lossy().as_bytes()).ok()
}

fn extract_c_string_checked(buf: &[u8], reported_len: c_int) -> String {
    let Ok(used) = usize::try_from(reported_len) else {
        return String::new();
    };
    if used == 0 {
        return String::new();
    }
    let slice = &buf[..used.min(buf.len())];
    CStr::from_bytes_until_nul(slice).map_or_else(
        |_| String::from_utf8_lossy(slice).trim_end_matches('\0').to_owned(),
        |c| c.to_string_lossy().into_owned(),
    )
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

/// Strictly classifies `KalkanCrypt` `KEY_USAGE` and `EXT_KEY_USAGE` strings with OID token boundaries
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

/// Parses `KalkanCrypt` `NOTBEFORE` / `NOTAFTER` strings safely (ASCII-checked, checked arithmetic,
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
    let mut trimmed = dn.trim();
    // Explicitly strip OpenSSL/Kalkan `subject=` prefix safely without slicing mid-UTF-8 char!
    if trimmed.as_bytes().get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"subject=")) {
        trimmed = trimmed[8..].trim();
    }
    let parsed = parse_nca_subject_dn(trimmed);
    let full_name = parsed.full_name();
    (parsed.iin, parsed.bin, full_name, parsed.organization, parsed.has_conflicting_id)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "FFI unit test harness assertions")]
pub(crate) mod tests {
    use std::cell::RefCell;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use unbatch_auth::__kz_parse::{
        TAG_BOOLEAN, TAG_CONSTRUCTED_OCTET_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
        encode_der_tlv,
    };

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
    #[expect(clippy::struct_excessive_bools, reason = "mock FFI harness tracks independent fault-injection flags")]
    pub(crate) struct MockFfiState {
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
        /// Per-path responses for `X509ValidateCertificate` (`path_substring` -> `(rc, out_info)`)
        validate_rules: Vec<(String, c_ulong, String)>,
        validate_default: (c_ulong, String),
        validate_retry_once: bool,
        cert_prop_retry_once: bool,
        last_err_retry_once: bool,
        last_err_str: String,
        last_err_code: c_ulong,
        loaded_ca_calls: Vec<(String, c_int)>,
        load_keystore_calls: usize,
        last_keystore_storage: c_int,
        last_keystore_path: String,
        last_keystore_password: String,
        last_keystore_alias: String,
        load_keystore_rc: c_ulong,
        sign_data_calls: usize,
        last_sign_data_flags: c_int,
        last_sign_data_alias: String,
        last_sign_data_input: Vec<u8>,
        pub(crate) sign_data_output: Vec<u8>,
        sign_data_rc: c_ulong,
        sign_xml_calls: usize,
        last_sign_xml_flags: c_int,
        last_sign_xml_alias: String,
        last_sign_xml_node_id: String,
        last_sign_xml_parent_node: String,
        last_sign_xml_parent_ns: String,
        sign_xml_output: String,
        sign_xml_rc: c_ulong,
        tsa_set_url_calls: usize,
        last_tsa_url: String,
        get_time_calls: usize,
        last_get_time_flags: c_int,
        get_time_value: c_longlong,
        get_time_rc: c_ulong,
    }

    thread_local! {
        static MOCK_STATE: RefCell<MockFfiState> = RefCell::new(MockFfiState::default());
    }

    pub(crate) fn reset_mock_state(f: impl FnOnce(&mut MockFfiState)) {
        MOCK_STATE.with(|cell| {
            let mut st = MockFfiState {
                verify_data_cert_pem: "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----".into(),
                verify_data_info: "VerifyData OK".into(),
                verify_xml_info: "VerifyXML OK".into(),
                xml_cert_pem: "-----BEGIN CERTIFICATE-----\nMOCKXML\n-----END CERTIFICATE-----".into(),
                validate_default: (0, "Certificate is valid. OCSP status: GOOD".into()),
                sign_data_output: b"MOCK-SIGNED-CMS-DER".to_vec(),
                sign_xml_output: "<doc><ds:Signature/></doc>".into(),
                get_time_value: 1_760_000_777,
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
                .map_or_else(|| st.validate_default.clone(), |(_, rc, info)| (*rc, info.clone()));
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

    unsafe extern "C" fn mock_load_keystore(
        storage: c_int,
        password: *const c_char,
        pass_len: c_int,
        container: *const c_char,
        container_len: c_int,
        alias: *const c_char,
    ) -> c_ulong {
        // SAFETY: `password`, `container`, and `alias` are valid NUL-terminated C strings passed by `load_pkcs12_keystore`.
        let pass_s = unsafe { CStr::from_ptr(password) }.to_string_lossy().into_owned();
        // SAFETY: `container` is a valid NUL-terminated C string passed by `load_pkcs12_keystore`.
        let path_s = unsafe { CStr::from_ptr(container) }.to_string_lossy().into_owned();
        // SAFETY: `alias` is a valid NUL-terminated C string passed by `load_pkcs12_keystore`.
        let alias_s = unsafe { CStr::from_ptr(alias) }.to_string_lossy().into_owned();
        assert_eq!(pass_s.len(), usize::try_from(pass_len).unwrap());
        assert_eq!(path_s.len(), usize::try_from(container_len).unwrap());
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.load_keystore_calls += 1;
            st.last_keystore_storage = storage;
            st.last_keystore_password = pass_s;
            st.last_keystore_path = path_s;
            st.last_keystore_alias = alias_s;
            st.load_keystore_rc
        })
    }

    unsafe extern "C" fn mock_sign_data(
        alias: *const c_char,
        flags: c_int,
        in_data: *const c_char,
        in_data_len: c_int,
        _in_sign: *mut c_uchar,
        in_sign_len: c_int,
        out_sign: *mut c_uchar,
        out_sign_len: *mut c_int,
    ) -> c_ulong {
        assert_eq!(in_sign_len, 0);
        // SAFETY: `alias` is a valid NUL-terminated C string passed by `sign_cms`.
        let alias_s = unsafe { CStr::from_ptr(alias) }.to_string_lossy().into_owned();
        let in_len = usize::try_from(in_data_len).unwrap();
        // SAFETY: `in_data` is readable for `in_len` bytes per `sign_cms`.
        let input = unsafe { std::slice::from_raw_parts(in_data.cast::<u8>(), in_len) }.to_vec();
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.sign_data_calls += 1;
            st.last_sign_data_flags = flags;
            st.last_sign_data_alias = alias_s;
            st.last_sign_data_input = input;
            if st.sign_data_rc != 0 {
                return st.sign_data_rc;
            }
            // SAFETY: `out_sign_len` is valid for reading per `sign_cms`.
            let cap = usize::try_from(unsafe { *out_sign_len }).unwrap_or(0);
            if st.sign_data_output.len() > cap {
                return KCR_BUFFER_TOO_SMALL;
            }
            // SAFETY: `out_sign` is writable for `cap >= sign_data_output.len()` bytes and non-overlapping.
            unsafe {
                std::ptr::copy_nonoverlapping(st.sign_data_output.as_ptr(), out_sign, st.sign_data_output.len());
            }
            let written = c_int::try_from(st.sign_data_output.len()).unwrap();
            // SAFETY: `out_sign_len` is valid for writing per `sign_cms`.
            unsafe { *out_sign_len = written };
            0
        })
    }

    unsafe extern "C" fn mock_sign_xml(
        alias: *const c_char,
        flags: c_int,
        in_data: *const c_char,
        in_data_len: c_int,
        out_sign: *mut c_uchar,
        out_sign_len: *mut c_int,
        sign_node_id: *const c_char,
        parent_sign_node: *const c_char,
        parent_namespace: *const c_char,
    ) -> c_ulong {
        // SAFETY: `alias` is a valid NUL-terminated C string passed by `sign_xml`.
        let alias_s = unsafe { CStr::from_ptr(alias) }.to_string_lossy().into_owned();
        // SAFETY: `in_data` is a valid NUL-terminated C string passed by `sign_xml`.
        let xml_s = unsafe { CStr::from_ptr(in_data) }.to_string_lossy().into_owned();
        assert_eq!(xml_s.len(), usize::try_from(in_data_len).unwrap());
        // SAFETY: `sign_node_id` is a valid NUL-terminated C string passed by `sign_xml`.
        let node_id_s = unsafe { CStr::from_ptr(sign_node_id) }.to_string_lossy().into_owned();
        // SAFETY: `parent_sign_node` is a valid NUL-terminated C string passed by `sign_xml`.
        let parent_node_s = unsafe { CStr::from_ptr(parent_sign_node) }.to_string_lossy().into_owned();
        // SAFETY: `parent_namespace` is a valid NUL-terminated C string passed by `sign_xml`.
        let parent_ns_s = unsafe { CStr::from_ptr(parent_namespace) }.to_string_lossy().into_owned();
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.sign_xml_calls += 1;
            st.last_sign_xml_flags = flags;
            st.last_sign_xml_alias = alias_s;
            st.last_sign_xml_node_id = node_id_s;
            st.last_sign_xml_parent_node = parent_node_s;
            st.last_sign_xml_parent_ns = parent_ns_s;
            if st.sign_xml_rc != 0 {
                return st.sign_xml_rc;
            }
            let bytes = st.sign_xml_output.as_bytes();
            // SAFETY: `out_sign` and `out_sign_len` are valid output pointers from `sign_xml`.
            unsafe { write_c_buf(out_sign.cast::<c_char>(), out_sign_len, bytes) }
        })
    }

    unsafe extern "C" fn mock_tsa_set_url(tsa_url: *const c_char) {
        // SAFETY: `tsa_url` is a valid NUL-terminated C string passed by `set_tsa_url`.
        let url_s = unsafe { CStr::from_ptr(tsa_url) }.to_string_lossy().into_owned();
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.tsa_set_url_calls += 1;
            st.last_tsa_url = url_s;
        });
    }

    unsafe extern "C" fn mock_get_time_from_sig(
        in_data: *const c_char,
        in_data_len: c_int,
        flags: c_int,
        in_sig_id: c_int,
        out_date_time: *mut c_longlong,
    ) -> c_ulong {
        assert!(in_data_len > 0);
        assert_eq!(in_sig_id, 1);
        if (flags & KC_IN_DER) == 0 {
            // Non-DER inputs (XML/PEM) MUST be NUL-terminated for C XMLSec callers.
            // SAFETY: `get_time_from_sig` guarantees `in_data` is NUL-terminated when `(flags & KC_IN_DER) == 0`.
            let c_str = unsafe { CStr::from_ptr(in_data) };
            assert_eq!(c_str.to_bytes().len(), usize::try_from(in_data_len).unwrap());
        }
        MOCK_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.get_time_calls += 1;
            st.last_get_time_flags = flags;
            if st.get_time_rc != 0 {
                return st.get_time_rc;
            }
            // SAFETY: `out_date_time` is a valid aligned out-pointer from `get_time_from_sig`.
            unsafe { *out_date_time = st.get_time_value };
            0
        })
    }

    struct SyncVtable(KcFunctionList);

    // SAFETY: `KcFunctionList` in tests is an immutable C function-pointer table with null unused slots.
    unsafe impl Sync for SyncVtable {}

    static MOCK_VTABLE: SyncVtable = SyncVtable(KcFunctionList {
        kc_init: Some(mock_kc_init),
        kc_get_tokens: std::ptr::null(),
        kc_get_certificates_list: std::ptr::null(),
        kc_load_keystore: Some(mock_load_keystore),
        x509_load_certificate_from_file: Some(mock_load_cert_from_file),
        x509_load_certificate_from_buffer: std::ptr::null(),
        x509_export_certificate_from_store: std::ptr::null(),
        x509_certificate_get_info: Some(mock_cert_get_info),
        x509_validate_certificate: Some(mock_validate_cert),
        hash_data: std::ptr::null(),
        sign_hash: std::ptr::null(),
        sign_data: Some(mock_sign_data),
        sign_xml: Some(mock_sign_xml),
        verify_data: Some(mock_verify_data),
        verify_xml: Some(mock_verify_xml),
        kc_get_cert_from_xml: Some(mock_get_cert_from_xml),
        kc_get_sig_alg_from_xml: std::ptr::null(),
        kc_get_last_error: Some(mock_get_last_error),
        kc_get_last_error_string: Some(mock_get_last_error_string),
        kc_xml_finalize: Some(mock_kc_xml_finalize),
        kc_finalize: Some(mock_kc_finalize),
        kc_tsa_set_url: Some(mock_tsa_set_url),
        kc_get_time_from_sig: Some(mock_get_time_from_sig),
        kc_set_proxy: std::ptr::null(),
        kc_get_cert_from_cms: std::ptr::null(),
        sign_wsse: std::ptr::null(),
        zip_con_verify: std::ptr::null(),
        zip_con_sign: std::ptr::null(),
        kc_get_cert_from_zip_file: std::ptr::null(),
    });

    pub(crate) fn make_mock_engine(config: KalkanRuntimeConfig) -> KalkanEngine {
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
            std::fs::write(&real_crl, [0x30, 0x03, 0x01, 0x01, 0x00]).unwrap();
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
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_load_keystore), 3 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_load_certificate_from_file), 4 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_certificate_get_info), 7 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, x509_validate_certificate), 8 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, sign_data), 11 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, sign_xml), 12 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, verify_data), 13 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, verify_xml), 14 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_cert_from_xml), 15 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_last_error), 17 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_last_error_string), 18 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_xml_finalize), 19 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_finalize), 20 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_tsa_set_url), 21 * ptr_sz);
        assert_eq!(std::mem::offset_of!(KcFunctionList, kc_get_time_from_sig), 22 * ptr_sz);
    }

    #[test]
    fn mock_vtable_signing_keystore_tsa_xml_and_time_slots() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        reset_mock_state(|_| {});
        {
            let mut eng = make_mock_engine(KalkanRuntimeConfig::default());

            // Signing must fail closed before keystore is loaded.
            assert!(!eng.signing_ready());
            assert!(!eng.tsa_configured());
            assert!(eng.sign_cms(b"data", false, false).is_err());
            assert!(eng.sign_xml("<doc/>", None, None, None, false).is_err());

            // Interior NUL inputs rejected before FFI.
            assert!(eng.load_pkcs12_keystore(std::path::Path::new("/keys/org.p12"), b"bad\0pass", None).is_err());
            assert!(eng.load_pkcs12_keystore(std::path::Path::new("/keys/org.p12"), b"secret", Some("a\0b")).is_err());
            assert!(eng.set_tsa_url("http://tsp.pki.gov.kz\0").is_err());
            assert!(eng.set_tsa_url("ftp://invalid.example").is_err());

            // Load PKCS#12 keystore (slot 3).
            eng.load_pkcs12_keystore(std::path::Path::new("/keys/org.p12"), b"top-secret", Some("sign-alias"))
                .expect("KC_LoadKeyStore must succeed");
            assert!(eng.signing_ready());
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.load_keystore_calls, 1);
                assert_eq!(st.last_keystore_storage, KCST_PKCS12);
                assert_eq!(st.last_keystore_path, "/keys/org.p12");
                assert_eq!(st.last_keystore_password, "top-secret");
                assert_eq!(st.last_keystore_alias, "sign-alias");
            });

            // Requesting TSA without configuring TSA URL fails closed.
            assert!(eng.sign_cms(b"payload", true, true).is_err());
            assert!(eng.sign_xml("<doc/>", None, None, None, true).is_err());

            // Configure TSA URL (slot 21).
            eng.set_tsa_url("http://tsp.pki.gov.kz:80").expect("KC_TSASetUrl must succeed");
            assert!(eng.tsa_configured());
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.tsa_set_url_calls, 1);
                assert_eq!(st.last_tsa_url, "http://tsp.pki.gov.kz:80");
            });

            // SignData attached without TSA, then detached with TSA (slot 11).
            let attached = eng.sign_cms(b"hello-cms", false, false).expect("SignData attached must succeed");
            assert_eq!(attached, b"MOCK-SIGNED-CMS-DER");
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.last_sign_data_flags, KC_SIGN_CMS | KC_OUT_DER);
                assert_eq!(st.last_sign_data_alias, "sign-alias");
                assert_eq!(st.last_sign_data_input, b"hello-cms");
            });

            let detached_tsa = eng.sign_cms(b"pdf-digest", true, true).expect("SignData detached+TSA must succeed");
            assert_eq!(detached_tsa, b"MOCK-SIGNED-CMS-DER");
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.sign_data_calls, 2);
                assert_eq!(st.last_sign_data_flags, KC_SIGN_CMS | KC_OUT_DER | KC_DETACHED_DATA | KC_WITH_TIMESTAMP);
            });

            // SignXML with node/parent/namespace and TSA (slot 12) + KC_XMLFinalize cleanup.
            let signed_xml = eng
                .sign_xml("<doc Id=\"n1\"/>", Some("n1"), Some("doc"), Some("urn:kz:test"), true)
                .expect("SignXML must succeed");
            assert_eq!(signed_xml, "<doc><ds:Signature/></doc>");
            MOCK_STATE.with(|s| {
                let st = s.borrow();
                assert_eq!(st.sign_xml_calls, 1);
                assert_eq!(st.last_sign_xml_flags, KC_WITH_TIMESTAMP);
                assert_eq!(st.last_sign_xml_alias, "sign-alias");
                assert_eq!(st.last_sign_xml_node_id, "n1");
                assert_eq!(st.last_sign_xml_parent_node, "doc");
                assert_eq!(st.last_sign_xml_parent_ns, "urn:kz:test");
                assert_eq!(st.xml_finalize_calls, 1);
            });

            // Interior NUL in SignXML arguments rejected before FFI.
            assert!(eng.sign_xml("<doc>\0</doc>", None, None, None, false).is_err());
            assert!(eng.sign_xml("<doc/>", Some("n\x00x"), None, None, false).is_err());

            // Oversized signing inputs (> MAX_SIGN_INPUT_BYTES) rejected before FFI.
            assert!(eng.sign_cms(&vec![0xAB; MAX_SIGN_INPUT_BYTES + 1], true, false).is_err());
            assert!(eng.sign_xml(&"X".repeat(MAX_SIGN_INPUT_BYTES + 1), None, None, None, false).is_err());

            // KC_GetTimeFromSig (slot 22): valid CMS DER timestamp, XML NUL-terminated + KC_XMLFinalize,
            // interior NUL rejection, KCR_NOTSATOKEN -> Ok(None), error -> Err.
            let ts = eng.get_time_from_sig(&detached_tsa, KC_SIGN_CMS | KC_IN_DER).expect("get_time_from_sig ok");
            assert_eq!(ts, Some(1_760_000_777));

            // XML non-DER timestamp extraction must pass NUL-terminated buffer and run KC_XMLFinalize!
            let xml_ts = eng.get_time_from_sig(signed_xml.as_bytes(), 0).expect("xml get_time_from_sig ok");
            assert_eq!(xml_ts, Some(1_760_000_777));
            assert!(eng.get_time_from_sig(b"<doc>\0</doc>", 0).is_err());
            MOCK_STATE.with(|s| {
                let mut st = s.borrow_mut();
                assert_eq!(st.get_time_calls, 2);
                assert_eq!(st.last_get_time_flags, 0);
                assert_eq!(st.xml_finalize_calls, 2, "XML get_time_from_sig must call KC_XMLFinalize");
                st.get_time_rc = KCR_NOTSATOKEN;
            });
            assert_eq!(eng.get_time_from_sig(&attached, KC_SIGN_CMS | KC_IN_DER).expect("no TSA token"), None);

            MOCK_STATE.with(|s| {
                let mut st = s.borrow_mut();
                st.get_time_rc = 0x08F0_0099;
                st.last_err_str = "corrupt signature".into();
            });
            assert!(eng.get_time_from_sig(&attached, KC_SIGN_CMS | KC_IN_DER).is_err());
        }
        MOCK_STATE.with(|s| {
            let st = s.borrow();
            assert_eq!(st.xml_finalize_calls, 3);
            assert_eq!(st.finalize_calls, 1);
        });
    }

    #[test]
    fn zeroize_bytes_scrubs_buffer_under_miri() {
        let mut buf = b"super-secret-password".to_vec();
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn reload_crls_and_secret_password_file_bounds() {
        let _lock = TEST_ENGINE_LOCK.blocking_lock();
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("unbatch-crl-pw-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let crl1 = dir.join("nca_gost2022.crl");
        let crl2 = dir.join("nca_d_gost2022.crl");
        // Valid DER ASN.1 SEQUENCE prefix and PEM X509 CRL header
        std::fs::write(&crl1, [0x30, 0x03, 0x01, 0x01, 0x00]).unwrap();
        std::fs::write(&crl2, b"-----BEGIN X509 CRL-----\nMAAA\n-----END X509 CRL-----\n").unwrap();

        reset_mock_state(|_| {});
        {
            let mut eng = make_mock_engine(KalkanRuntimeConfig { crl_dir: Some(dir.clone()), ..Default::default() });
            let loaded = eng.reload_crls(std::slice::from_ref(&crl1)).expect("reload single crl");
            assert_eq!(loaded, 1);
            assert_eq!(eng.crl_count(), 1);
            assert!(eng.crl_loaded());

            // Atomic failure: passing one missing file must NOT clobber existing CRL list!
            assert!(eng.reload_crls(&[crl1.clone(), dir.join("missing.crl")]).is_err());
            assert_eq!(eng.crl_count(), 1);

            // Corrupt non-DER/non-PEM CRL file MUST fail and preserve active CRL list.
            let bad_crl = dir.join("corrupt.crl");
            std::fs::write(&bad_crl, b"not-a-valid-crl-payload").unwrap();
            assert!(eng.reload_crls(&[crl1.clone(), bad_crl.clone()]).is_err());
            assert_eq!(eng.crl_count(), 1);
            // Directory scan seeing corrupt.crl MUST also fail and preserve active CRL list.
            assert!(eng.reload_crls_from_dir().is_err());
            assert_eq!(eng.crl_count(), 1);
            std::fs::remove_file(&bad_crl).unwrap();

            // Empty CRL file MUST fail and preserve active CRL list.
            let empty_crl = dir.join("empty.crl");
            std::fs::write(&empty_crl, b"").unwrap();
            assert!(eng.reload_crls(std::slice::from_ref(&empty_crl)).is_err());
            assert_eq!(eng.crl_count(), 1);
            std::fs::remove_file(&empty_crl).unwrap();

            // Exceeding MAX_CRL_FILES MUST fail and preserve active CRL list.
            let too_many: Vec<PathBuf> = (0..=MAX_CRL_FILES).map(|_| crl1.clone()).collect();
            assert!(eng.reload_crls(&too_many).is_err());
            assert_eq!(eng.crl_count(), 1);

            // Directory reload picks up both valid CRLs (DER + PEM) atomically.
            let dir_count = eng.reload_crls_from_dir().expect("reload from dir");
            assert_eq!(dir_count, 2);
            assert_eq!(eng.crl_count(), 2);

            // Emptying crl_dir MUST NOT wipe the active non-empty CRL index.
            std::fs::remove_file(&crl1).unwrap();
            std::fs::remove_file(&crl2).unwrap();
            assert!(eng.reload_crls_from_dir().is_err());
            assert_eq!(eng.crl_count(), 2, "empty directory scan must preserve last known-good CRL index");
            eng.refresh_crl_if_changed(true);
            assert_eq!(eng.crl_count(), 2, "refresh_crl_if_changed must preserve last known-good CRL index");
        }

        // SecretPassword file loading, trailing newline stripping, empty and oversized rejection.
        let pw_ok = dir.join("pass.txt");
        std::fs::write(&pw_ok, b"my-key-pass\r\n").unwrap();
        let secret = SecretPassword::from_file(&pw_ok).expect("valid password file");
        assert_eq!(secret.as_bytes(), b"my-key-pass");
        assert_eq!(format!("{secret:?}"), "SecretPassword(<redacted>)");
        drop(secret);

        let pw_empty = dir.join("empty.txt");
        std::fs::write(&pw_empty, b"\n\r\n").unwrap();
        assert!(SecretPassword::from_file(&pw_empty).is_err());

        let pw_big = dir.join("big.txt");
        std::fs::write(&pw_big, vec![b'A'; MAX_PASSWORD_FILE_BYTES + 1]).unwrap();
        assert!(SecretPassword::from_file(&pw_big).is_err());

        let pw_nul = dir.join("nul.txt");
        std::fs::write(&pw_nul, b"abc\0def").unwrap();
        assert!(SecretPassword::from_file(&pw_nul).is_err());

        let _ = std::fs::remove_dir_all(&dir);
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
            parse_subject_dn_fields(r"CN=\D0\98\D0\92\D0\90\D0\9D,SERIALNUMBER=IIN900101300123");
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
