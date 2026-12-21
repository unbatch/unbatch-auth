//! Isolated Unix Domain Socket worker process for Kazakhstan NCA RK `KalkanCrypt`
//! (`libkalkancryptwr-64.so`) CMS/XML EDS signature verification.
//!
//! Running the proprietary C shared library inside a dedicated process ensures that
//! memory safety bugs, global state corruption, or crashes inside C code never affect
//! the host application server. Only [`kalkan_ffi`] is permitted to contain `unsafe` code;
//! this entry-point and [`protocol`] enforce `#![deny(unsafe_code)]` / `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

mod kalkan_ffi;
mod protocol;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle as OsJoinHandle;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use tokio::sync::{mpsc, oneshot};

use crate::kalkan_ffi::{
    KC_IN_DER, KC_SIGN_CMS, KalkanEngine, KalkanError, KalkanRuntimeConfig, KalkanSigningConfig, MAX_SIGN_INPUT_BYTES,
};
#[cfg(any(unix, test))]
use crate::protocol::FrameError;
use crate::protocol::{MAX_IPC_FRAME_BYTES, WorkerRequest, WorkerResponse};

#[cfg(unix)]
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
#[cfg(unix)]
const MAX_OVERLOAD_REJECT_TASKS: usize = 16;
const MAX_QUEUED_JOBS: usize = 64;
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

struct WorkerJob {
    req: WorkerRequest,
    reply: oneshot::Sender<WorkerResponse>,
}

/// Lock-free + bounded-channel handle to the single dedicated OS thread owning `KalkanEngine`.
#[derive(Clone)]
#[cfg_attr(all(not(unix), not(test)), expect(dead_code, reason = "Unix-only UDS worker runtime"))]
struct EngineHandle {
    tx: mpsc::Sender<WorkerJob>,
    library_loaded: Arc<AtomicBool>,
    crl_loaded: Arc<AtomicBool>,
    crl_count: Arc<AtomicUsize>,
    signing_ready: Arc<AtomicBool>,
    tsa_configured: Arc<AtomicBool>,
}

impl EngineHandle {
    /// Spawns ONE dedicated OS thread that exclusively loads and drives `KalkanEngine` (`!Send`).
    /// Returns both the cloneable [`EngineHandle`] and the OS thread [`OsJoinHandle`] so shutdown
    /// can drop the handle, close the channel, and join the FFI thread cleanly.
    ///
    /// When `cfg.signing.enabled` is `true`, startup fails closed (`Err`) if the library or
    /// PKCS#12 signing keystore fails to initialize.
    ///
    /// If the FFI thread panics unexpectedly, the worker exits with code 1 so systemd/supervisor
    /// restarts it cleanly instead of continuing with poisoned C library state.
    fn spawn(cfg: KalkanRuntimeConfig) -> std::io::Result<(Self, OsJoinHandle<()>)> {
        let (tx, mut rx) = mpsc::channel::<WorkerJob>(MAX_QUEUED_JOBS);
        let library_loaded = Arc::new(AtomicBool::new(false));
        let crl_loaded = Arc::new(AtomicBool::new(false));
        let crl_count = Arc::new(AtomicUsize::new(0));
        let signing_ready = Arc::new(AtomicBool::new(false));
        let tsa_configured = Arc::new(AtomicBool::new(false));
        let lib_flag = Arc::clone(&library_loaded);
        let crl_flag = Arc::clone(&crl_loaded);
        let crl_cnt = Arc::clone(&crl_count);
        let sign_flag = Arc::clone(&signing_ready);
        let tsa_flag = Arc::clone(&tsa_configured);
        let require_signing = cfg.signing.enabled;
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let thread_handle = std::thread::Builder::new().name("kalkan-ffi".to_owned()).spawn(move || {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let mut engine = match KalkanEngine::load(cfg.clone()) {
                    Ok(eng) => {
                        tracing::info!(
                            lib = %cfg.library_path.display(),
                            crl_count = eng.crl_count(),
                            signing_ready = eng.signing_ready(),
                            tsa_configured = eng.tsa_configured(),
                            "KalkanCrypt library initialized on dedicated OS thread"
                        );
                        lib_flag.store(true, Ordering::Release);
                        crl_flag.store(eng.crl_loaded(), Ordering::Release);
                        crl_cnt.store(eng.crl_count(), Ordering::Release);
                        sign_flag.store(eng.signing_ready(), Ordering::Release);
                        tsa_flag.store(eng.tsa_configured(), Ordering::Release);
                        let _ = init_tx.send(Ok(()));
                        Some(eng)
                    }
                    Err(e) => {
                        lib_flag.store(false, Ordering::Release);
                        crl_flag.store(false, Ordering::Release);
                        crl_cnt.store(0, Ordering::Release);
                        sign_flag.store(false, Ordering::Release);
                        tsa_flag.store(false, Ordering::Release);
                        if require_signing {
                            tracing::error!(error = %e, "UNBATCH_KALKAN_SIGN_ENABLED=1 failed to initialize signing keystore; failing closed");
                            let _ = init_tx.send(Err(e.to_string()));
                            return;
                        }
                        tracing::error!(error = %e, "failed to load KalkanCrypt library; worker will answer Health=false and return errors");
                        let _ = init_tx.send(Ok(()));
                        None
                    }
                };

                while let Some(job) = rx.blocking_recv() {
                    // Skip abandoned jobs whose caller timed out or disconnected while queued.
                    if job.reply.is_closed() {
                        continue;
                    }
                    let resp = dispatch_on_engine_thread(&mut engine, job.req);
                    if let Some(eng) = engine.as_ref() {
                        crl_flag.store(eng.crl_loaded(), Ordering::Release);
                        crl_cnt.store(eng.crl_count(), Ordering::Release);
                        sign_flag.store(eng.signing_ready(), Ordering::Release);
                        tsa_flag.store(eng.tsa_configured(), Ordering::Release);
                    }
                    let _ = job.reply.send(resp);
                }
            }));
            if res.is_err() {
                tracing::error!("kalkan-ffi thread panicked; exiting worker process cleanly for supervisor restart");
                std::process::exit(1);
            }
        })?;

        if require_signing {
            match init_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    drop(tx);
                    let _ = thread_handle.join();
                    return Err(std::io::Error::other(err));
                }
                Err(_) => {
                    drop(tx);
                    let _ = thread_handle.join();
                    return Err(std::io::Error::other("kalkan-ffi thread exited during signing initialization"));
                }
            }
        }

        Ok((Self { tx, library_loaded, crl_loaded, crl_count, signing_ready, tsa_configured }, thread_handle))
    }

    #[cfg_attr(all(not(unix), not(test)), expect(dead_code, reason = "Unix-only UDS worker runtime"))]
    async fn dispatch(&self, req: WorkerRequest) -> WorkerResponse {
        // Answer Health lock-free immediately without queuing behind slow OCSP calls!
        if matches!(req, WorkerRequest::Health { .. }) {
            return WorkerResponse::healthy(
                self.library_loaded.load(Ordering::Acquire),
                self.crl_loaded.load(Ordering::Acquire),
                self.crl_count.load(Ordering::Acquire),
                self.signing_ready.load(Ordering::Acquire),
                self.tsa_configured.load(Ordering::Acquire),
            );
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.try_send(WorkerJob { req, reply: reply_tx }).is_err() {
            return WorkerResponse::error("kalkan worker queue overloaded or closed");
        }
        match tokio::time::timeout(DISPATCH_TIMEOUT, reply_rx).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(_)) => WorkerResponse::error("kalkan-ffi worker thread stopped"),
            Err(_) => WorkerResponse::error("kalkan worker request timed out"),
        }
    }
}

fn ensure_signed_response_fits_frame(resp: WorkerResponse) -> WorkerResponse {
    match serde_json::to_vec(&resp) {
        Ok(encoded) if encoded.len() <= MAX_IPC_FRAME_BYTES => resp,
        Ok(encoded) => {
            tracing::warn!(
                bytes = encoded.len(),
                limit = MAX_IPC_FRAME_BYTES,
                "signed response exceeds IPC frame limit"
            );
            WorkerResponse::error("signed output exceeds 2 MiB IPC frame limit")
        }
        Err(e) => WorkerResponse::error(format!("failed to serialize signed response: {e}")),
    }
}

fn dispatch_sign_cms(
    eng: &mut KalkanEngine,
    payload_b64: &str,
    detached: bool,
    with_timestamp: bool,
) -> WorkerResponse {
    if !eng.signing_ready() {
        return WorkerResponse::error(
            "server-side signing is disabled (start worker with UNBATCH_KALKAN_SIGN_ENABLED=1)",
        );
    }
    if payload_b64.len() > MAX_IPC_FRAME_BYTES {
        return WorkerResponse::error("SignCms payload exceeds 2 MiB IPC limit");
    }
    let payload = match BASE64_STD.decode(payload_b64.as_bytes()) {
        Ok(bytes) => bytes,
        Err(e) => return WorkerResponse::error(format!("invalid payload_b64: {e}")),
    };
    if payload.is_empty() || payload.len() > MAX_SIGN_INPUT_BYTES {
        return WorkerResponse::error(format!(
            "SignCms decoded payload must be between 1 byte and {MAX_SIGN_INPUT_BYTES} bytes"
        ));
    }
    match eng.sign_cms(&payload, detached, with_timestamp) {
        Ok(sig_bytes) => {
            let tsa_time_unix = if with_timestamp {
                match eng.get_time_from_sig(&sig_bytes, KC_SIGN_CMS | KC_IN_DER) {
                    Ok(ts) => ts,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to extract TSA timestamp from signed CMS");
                        None
                    }
                }
            } else {
                None
            };
            ensure_signed_response_fits_frame(WorkerResponse::signed(BASE64_STD.encode(&sig_bytes), tsa_time_unix))
        }
        Err(e) => WorkerResponse::error(e),
    }
}

fn dispatch_sign_xml(
    eng: &mut KalkanEngine,
    xml: &str,
    sign_node_id: Option<&str>,
    parent_sign_node: Option<&str>,
    parent_namespace: Option<&str>,
    with_timestamp: bool,
) -> WorkerResponse {
    if !eng.signing_ready() {
        return WorkerResponse::error(
            "server-side signing is disabled (start worker with UNBATCH_KALKAN_SIGN_ENABLED=1)",
        );
    }
    if xml.is_empty() || xml.len() > MAX_SIGN_INPUT_BYTES {
        return WorkerResponse::error(format!(
            "SignXml payload must be between 1 byte and {MAX_SIGN_INPUT_BYTES} bytes"
        ));
    }
    match eng.sign_xml(xml, sign_node_id, parent_sign_node, parent_namespace, with_timestamp) {
        Ok(signed_xml) => {
            let tsa_time_unix = if with_timestamp {
                match eng.get_time_from_sig(signed_xml.as_bytes(), 0) {
                    Ok(ts) => ts,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to extract TSA timestamp from signed XML");
                        None
                    }
                }
            } else {
                None
            };
            ensure_signed_response_fits_frame(WorkerResponse::signed(
                BASE64_STD.encode(signed_xml.as_bytes()),
                tsa_time_unix,
            ))
        }
        Err(e) => WorkerResponse::error(e),
    }
}

fn dispatch_on_engine_thread(engine: &mut Option<KalkanEngine>, req: WorkerRequest) -> WorkerResponse {
    match req {
        WorkerRequest::Health { .. } => {
            let library_loaded = engine.is_some();
            let crl_loaded = engine.as_ref().is_some_and(KalkanEngine::crl_loaded);
            let crl_count = engine.as_ref().map_or(0, KalkanEngine::crl_count);
            let signing_ready = engine.as_ref().is_some_and(KalkanEngine::signing_ready);
            let tsa_configured = engine.as_ref().is_some_and(KalkanEngine::tsa_configured);
            WorkerResponse::healthy(library_loaded, crl_loaded, crl_count, signing_ready, tsa_configured)
        }
        WorkerRequest::VerifyCms { cms_base64, expected_payload_b64, policy, revocation_mode, .. } => {
            let Some(eng) = engine.as_mut() else {
                return WorkerResponse::error("libkalkancryptwr-64.so is not loaded");
            };
            match eng.verify_cms(&cms_base64, &expected_payload_b64, policy, revocation_mode) {
                Ok(cert) => WorkerResponse::ok(cert),
                Err(KalkanError::Rejected { code, reason }) => WorkerResponse::rejected(code, reason),
                Err(e) => WorkerResponse::error(e.to_string()),
            }
        }
        WorkerRequest::VerifyXml { signed_xml, policy, revocation_mode, .. } => {
            let Some(eng) = engine.as_mut() else {
                return WorkerResponse::error("libkalkancryptwr-64.so is not loaded");
            };
            match eng.verify_xml(&signed_xml, policy, revocation_mode) {
                Ok(cert) => WorkerResponse::ok(cert),
                Err(KalkanError::Rejected { code, reason }) => WorkerResponse::rejected(code, reason),
                Err(e) => WorkerResponse::error(e.to_string()),
            }
        }
        WorkerRequest::SignCms { payload_b64, detached, with_timestamp, .. } => {
            let Some(eng) = engine.as_mut() else {
                return WorkerResponse::error("libkalkancryptwr-64.so is not loaded");
            };
            dispatch_sign_cms(eng, &payload_b64, detached, with_timestamp)
        }
        WorkerRequest::SignXml { xml, sign_node_id, parent_sign_node, parent_namespace, with_timestamp, .. } => {
            let Some(eng) = engine.as_mut() else {
                return WorkerResponse::error("libkalkancryptwr-64.so is not loaded");
            };
            dispatch_sign_xml(
                eng,
                &xml,
                sign_node_id.as_deref(),
                parent_sign_node.as_deref(),
                parent_namespace.as_deref(),
                with_timestamp,
            )
        }
        WorkerRequest::ReloadCrl { .. } => {
            let Some(eng) = engine.as_mut() else {
                return WorkerResponse::error("libkalkancryptwr-64.so is not loaded");
            };
            match eng.reload_crls_from_dir() {
                Ok(crl_count) => WorkerResponse::crl_reloaded(crl_count),
                Err(e) => WorkerResponse::error(e),
            }
        }
    }
}

fn load_runtime_config_from_env() -> (PathBuf, KalkanRuntimeConfig) {
    let socket_path = std::env::var("UNBATCH_KALKAN_SOCKET")
        .map_or_else(|_| PathBuf::from("/run/unbatch/kalkan.sock"), PathBuf::from);
    let library_path =
        std::env::var("UNBATCH_KALKAN_LIB").map_or_else(|_| PathBuf::from("libkalkancryptwr-64.so"), PathBuf::from);
    let ca_bundle_dir = std::env::var("UNBATCH_KALKAN_CA_DIR").ok().map(PathBuf::from);
    let crl_dir = std::env::var("UNBATCH_KALKAN_CRL_DIR").ok().map(PathBuf::from);
    let ocsp_url = std::env::var("UNBATCH_KALKAN_OCSP_URL").unwrap_or_else(|_| "http://ocsp.pki.gov.kz".to_owned());
    let allow_disabled_revocation = std::env::var("UNBATCH_KALKAN_ALLOW_DISABLED_REVOCATION")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    let sign_enabled = std::env::var("UNBATCH_KALKAN_SIGN_ENABLED")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let sign_key_path =
        std::env::var("UNBATCH_KALKAN_SIGN_KEY_PATH").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from);
    let sign_key_password_file =
        std::env::var("UNBATCH_KALKAN_SIGN_KEY_PASSWORD_FILE").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from);
    let sign_key_alias = std::env::var("UNBATCH_KALKAN_SIGN_ALIAS").ok().filter(|v| !v.trim().is_empty());
    let tsa_url = std::env::var("UNBATCH_KALKAN_TSA_URL").ok().filter(|v| !v.trim().is_empty());

    let signing = KalkanSigningConfig {
        enabled: sign_enabled,
        key_path: sign_key_path,
        key_password_file: sign_key_password_file,
        key_alias: sign_key_alias,
        tsa_url,
    };

    (
        socket_path,
        KalkanRuntimeConfig { library_path, ca_bundle_dir, crl_dir, ocsp_url, allow_disabled_revocation, signing },
    )
}

#[cfg(unix)]
async fn wait_for_peer_eof(stream: &tokio::net::UnixStream) {
    let mut buf = [0u8; 1];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {
                // Unexpected trailing byte from peer while waiting for response; keep waiting for EOF.
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

#[cfg(unix)]
fn prepare_unix_socket_fs(socket_path: &std::path::Path, expected_uid: u32) -> Result<std::fs::File, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    // 1. Create parent directory (skipping empty parent for relative filenames) with restrictive 0o700 mode.
    //    Never blindly `chmod 0700` shared system directories (e.g. `/tmp`, `/run`, `/var/run`).
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if !parent.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("failed to create socket parent dir {}: {e}", parent.display()))?;
        } else if let Ok(meta) = std::fs::metadata(parent) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                tracing::warn!(
                    dir = %parent.display(),
                    mode = format!("{mode:03o}"),
                    "socket parent directory is accessible to group/others; use a dedicated 0700 directory (e.g. /run/unbatch)"
                );
            }
        }
    }

    // 2. Acquire an exclusive non-blocking flock on `<socket_path>.lock` so a second worker
    //    can NEVER hijack a live socket, rejecting symlinks and foreign/group-writable lockfiles.
    let mut lock_os = socket_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    if let Ok(sym_meta) = std::fs::symlink_metadata(&lock_path)
        && (sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file())
    {
        return Err(format!("refusing to open non-regular/symlink lockfile {}", lock_path.display()));
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("failed to open lockfile {}: {e}", lock_path.display()))?;
    lock_file
        .try_lock()
        .map_err(|e| format!("another unbatch-kalkan-worker already holds lock {}: {e}", lock_path.display()))?;
    let lock_meta =
        lock_file.metadata().map_err(|e| format!("failed to stat lockfile {}: {e}", lock_path.display()))?;
    if !lock_meta.file_type().is_file() {
        return Err(format!("lockfile {} is not a regular file", lock_path.display()));
    }
    if lock_meta.uid() != expected_uid {
        return Err(format!(
            "lockfile {} owned by uid {}, expected worker uid {expected_uid}",
            lock_path.display(),
            lock_meta.uid()
        ));
    }
    let lock_mode = lock_meta.permissions().mode() & 0o777;
    if (lock_mode & 0o077) != 0 {
        return Err(format!(
            "lockfile {} has insecure permissions {:03o} (must not be accessible to group/others)",
            lock_path.display(),
            lock_mode
        ));
    }

    // 3. Only unlink an existing path if it is actually a Unix socket (never unlink regular files/symlinks).
    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if !meta.file_type().is_socket() {
            return Err(format!("refusing to unlink non-socket path {}", socket_path.display()));
        }
        std::fs::remove_file(socket_path)
            .map_err(|e| format!("failed to remove stale socket {}: {e}", socket_path.display()))?;
    }

    Ok(lock_file)
}

#[cfg(unix)]
fn is_authorized_unix_peer(stream: &tokio::net::UnixStream, expected_uid: u32) -> bool {
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == expected_uid => true,
        Ok(cred) => {
            tracing::warn!(peer_uid = cred.uid(), expected_uid, "rejected unauthorized UDS peer UID");
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to read UDS peer_cred; dropping connection");
            false
        }
    }
}

#[cfg(any(unix, test))]
async fn write_response_with_oversized_fallback<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &WorkerResponse,
) -> Result<(), FrameError> {
    match protocol::write_response(writer, resp).await {
        Err(FrameError::Oversized(sz)) => {
            tracing::warn!(
                bytes = sz,
                limit = MAX_IPC_FRAME_BYTES,
                "worker response exceeded IPC frame limit; sending compact error"
            );
            protocol::write_response(
                writer,
                &WorkerResponse::error(format!("worker response ({sz} bytes) exceeds 2 MiB IPC frame limit")),
            )
            .await
        }
        other => other,
    }
}

#[cfg(unix)]
async fn handle_unix_connection(
    mut stream: tokio::net::UnixStream,
    eng: EngineHandle,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _permit = permit;
    let req = match tokio::time::timeout(Duration::from_secs(3), protocol::read_request(&mut stream)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                protocol::write_response(&mut stream, &WorkerResponse::error(e.to_string())),
            )
            .await;
            return;
        }
        Err(_) => {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                protocol::write_response(&mut stream, &WorkerResponse::error("read timeout")),
            )
            .await;
            return;
        }
    };
    // Cancel queued verification promptly if the peer disconnects before a response is ready.
    let resp = if matches!(req, WorkerRequest::Health { .. }) {
        eng.dispatch(req).await
    } else {
        tokio::select! {
            biased;
            r = eng.dispatch(req) => r,
            () = wait_for_peer_eof(&stream) => {
                tracing::debug!("UDS peer disconnected while waiting for verification response");
                return;
            }
        }
    };
    let _ =
        tokio::time::timeout(Duration::from_secs(3), write_response_with_oversized_fallback(&mut stream, &resp)).await;
}

#[cfg(unix)]
async fn serve_unix(socket_path: PathBuf, engine: EngineHandle) -> Result<(), String> {
    serve_unix_with_shutdown(socket_path, engine, std::future::pending(), Duration::from_secs(5)).await
}

#[cfg(unix)]
#[tracing::instrument(skip_all, fields(socket = %socket_path.display()))]
async fn serve_unix_with_shutdown<F>(
    socket_path: PathBuf,
    engine: EngineHandle,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()>,
{
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    // Obtain our own effective UID portably in 100% safe Rust via an anonymous UDS pair.
    let (probe_a, _probe_b) =
        UnixStream::pair().map_err(|e| format!("failed to create UDS pair for EUID probe: {e}"))?;
    let expected_uid = probe_a.peer_cred().map_err(|e| format!("failed to query worker EUID: {e}"))?.uid();
    drop(probe_a);

    let setup_path = socket_path.clone();
    let lock_file = tokio::task::spawn_blocking(move || prepare_unix_socket_fs(&setup_path, expected_uid))
        .await
        .map_err(|e| format!("socket setup task failed: {e}"))??;

    let listener =
        UnixListener::bind(&socket_path).map_err(|e| format!("failed to bind UDS {}: {e}", socket_path.display()))?;
    let chmod_path = socket_path.clone();
    tokio::task::spawn_blocking(move || {
        std::fs::set_permissions(&chmod_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 {}: {e}", chmod_path.display()))
    })
    .await
    .map_err(|e| format!("chmod task failed: {e}"))??;

    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let overload_sem = Arc::new(Semaphore::new(MAX_OVERLOAD_REJECT_TASKS));
    let mut tasks = JoinSet::new();

    // Register BOTH SIGINT and SIGTERM signal streams once before the accept loop so signals
    // arriving between loop iterations are never lost.
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| format!("failed to register SIGINT handler: {e}"))?;
    let mut sigterm =
        signal(SignalKind::terminate()).map_err(|e| format!("failed to register SIGTERM handler: {e}"))?;
    let mut shutdown = std::pin::pin!(shutdown);

    tracing::info!(socket = %socket_path.display(), uid = expected_uid, "unbatch-kalkan-worker listening");

    loop {
        tokio::select! {
            () = &mut shutdown => {
                tracing::info!("received shutdown signal; shutting down unbatch-kalkan-worker");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("received SIGINT; shutting down unbatch-kalkan-worker");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM; shutting down unbatch-kalkan-worker");
                break;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (mut stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "UDS accept failed; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                // Enforce SO_PEERCRED UID check before reading untrusted bytes.
                if !is_authorized_unix_peer(&stream, expected_uid) {
                    continue;
                }

                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    tracing::warn!("max concurrent UDS connections reached; rejecting peer");
                    if let Ok(reject_permit) = Arc::clone(&overload_sem).try_acquire_owned() {
                        tasks.spawn(async move {
                            let _reject_permit = reject_permit;
                            let _ = tokio::time::timeout(
                                Duration::from_secs(1),
                                protocol::write_response(&mut stream, &WorkerResponse::error("worker overloaded")),
                            )
                            .await;
                        });
                    }
                    continue;
                };

                tasks.spawn(handle_unix_connection(stream, engine.clone(), permit));
            }
        }
    }

    drop(listener);
    let unlink_path = socket_path.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_file(&unlink_path);
    })
    .await;

    // Gracefully drain active connection tasks within a bounded window, then abort stragglers.
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(drain_timeout, drain).await.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    // Explicitly close channel sender so the dedicated kalkan-ffi OS thread finishes and runs KC_Finalize.
    drop(engine);
    // Keep the flock lockfile in place across restarts (unlinking after unlock introduces an inode race).
    drop(lock_file);
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();

    #[cfg(not(unix))]
    {
        let _ = (load_runtime_config_from_env, EngineHandle::spawn, dispatch_on_engine_thread);
        tracing::error!(
            "unbatch-kalkan-worker requires Linux/Unix Domain Sockets and libkalkancryptwr-64.so; \
             for Windows/macOS or pure-Rust deployments use OpenNCALayer (oncl-server) via OpenNcaLayerHttpVerifier"
        );
        ExitCode::from(2)
    }

    #[cfg(unix)]
    {
        let (socket_path, cfg) = load_runtime_config_from_env();
        let (engine, ffi_thread) = match EngineHandle::spawn(cfg) {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(error = %err, "failed to spawn dedicated kalkan-ffi OS thread");
                return ExitCode::FAILURE;
            }
        };
        let serve_res = serve_unix(socket_path, engine).await;

        // Join the kalkan-ffi OS thread on the blocking pool so KC_Finalize completes before exit.
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                let _ = ffi_thread.join();
            }),
        )
        .await;

        if let Err(err) = serve_res {
            tracing::error!(error = %err, "unbatch-kalkan-worker exited with error");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;
    use crate::protocol::IPC_PROTOCOL_VERSION;

    #[test]
    fn health_reports_unloaded_library_cleanly() {
        let mut engine: Option<KalkanEngine> = None;
        let resp = dispatch_on_engine_thread(&mut engine, WorkerRequest::Health { v: IPC_PROTOCOL_VERSION });
        assert!(matches!(
            resp,
            WorkerResponse::Healthy {
                v: IPC_PROTOCOL_VERSION,
                library_loaded: false,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: false,
                tsa_configured: false,
            }
        ));
    }

    #[test]
    fn signing_and_reload_rpcs_refuse_when_unloaded_or_disabled() {
        let mut engine: Option<KalkanEngine> = None;
        let sign_cms_resp = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignCms {
                v: IPC_PROTOCOL_VERSION,
                payload_b64: BASE64_STD.encode(b"payload"),
                detached: true,
                with_timestamp: false,
            },
        );
        assert!(matches!(sign_cms_resp, WorkerResponse::Error { .. }));

        let sign_xml_resp = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignXml {
                v: IPC_PROTOCOL_VERSION,
                xml: "<doc/>".into(),
                sign_node_id: None,
                parent_sign_node: None,
                parent_namespace: None,
                with_timestamp: false,
            },
        );
        assert!(matches!(sign_xml_resp, WorkerResponse::Error { .. }));

        let reload_resp = dispatch_on_engine_thread(&mut engine, WorkerRequest::ReloadCrl { v: IPC_PROTOCOL_VERSION });
        assert!(matches!(reload_resp, WorkerResponse::Error { .. }));
    }

    #[test]
    fn dispatch_sign_cms_xml_and_disabled_gate_with_mock_engine() {
        let _lock = crate::kalkan_ffi::tests::TEST_ENGINE_LOCK.blocking_lock();
        crate::kalkan_ffi::tests::reset_mock_state(|_| {});
        let mut engine = Some(crate::kalkan_ffi::tests::make_mock_engine(KalkanRuntimeConfig::default()));

        // Loaded engine with signing disabled MUST refuse signing RPCs with a clear error.
        let disabled_cms = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignCms {
                v: IPC_PROTOCOL_VERSION,
                payload_b64: BASE64_STD.encode(b"payload"),
                detached: true,
                with_timestamp: false,
            },
        );
        assert!(matches!(disabled_cms, WorkerResponse::Error { ref message, .. } if message.contains("disabled")));

        let disabled_xml = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignXml {
                v: IPC_PROTOCOL_VERSION,
                xml: "<doc/>".into(),
                sign_node_id: None,
                parent_sign_node: None,
                parent_namespace: None,
                with_timestamp: false,
            },
        );
        assert!(matches!(disabled_xml, WorkerResponse::Error { ref message, .. } if message.contains("disabled")));

        // After loading keystore + setting TSA URL, SignCms and SignXml return Signed with TSA timestamp.
        let eng_ref = engine.as_mut().unwrap();
        eng_ref.load_pkcs12_keystore(std::path::Path::new("/keys/server.p12"), b"pw", None).unwrap();
        eng_ref.set_tsa_url("http://tsp.pki.gov.kz:80").unwrap();

        let health = dispatch_on_engine_thread(&mut engine, WorkerRequest::Health { v: IPC_PROTOCOL_VERSION });
        assert!(matches!(
            health,
            WorkerResponse::Healthy {
                v: IPC_PROTOCOL_VERSION,
                library_loaded: true,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: true,
                tsa_configured: true,
            }
        ));

        let cms_resp = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignCms {
                v: IPC_PROTOCOL_VERSION,
                payload_b64: BASE64_STD.encode(b"pdf-bytes"),
                detached: true,
                with_timestamp: true,
            },
        );
        assert!(matches!(
            cms_resp,
            WorkerResponse::Signed { v: IPC_PROTOCOL_VERSION, tsa_time_unix: Some(1_760_000_777), .. }
        ));

        let xml_resp = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignXml {
                v: IPC_PROTOCOL_VERSION,
                xml: "<doc Id=\"n1\"/>".into(),
                sign_node_id: Some("n1".into()),
                parent_sign_node: Some("doc".into()),
                parent_namespace: None,
                with_timestamp: true,
            },
        );
        assert!(matches!(
            xml_resp,
            WorkerResponse::Signed { v: IPC_PROTOCOL_VERSION, tsa_time_unix: Some(1_760_000_777), .. }
        ));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn dispatch_sign_cms_rejects_oversized_input_and_oversized_signed_output() {
        let _lock = crate::kalkan_ffi::tests::TEST_ENGINE_LOCK.blocking_lock();
        crate::kalkan_ffi::tests::reset_mock_state(|_| {});
        let mut engine = Some(crate::kalkan_ffi::tests::make_mock_engine(KalkanRuntimeConfig::default()));
        let eng_ref = engine.as_mut().unwrap();
        eng_ref.load_pkcs12_keystore(std::path::Path::new("/keys/server.p12"), b"pw", None).unwrap();

        // Oversized signing inputs (> MAX_SIGN_INPUT_BYTES) are rejected cleanly.
        let big_cms_resp = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignCms {
                v: IPC_PROTOCOL_VERSION,
                payload_b64: BASE64_STD.encode(vec![0x55; MAX_SIGN_INPUT_BYTES + 1]),
                detached: false,
                with_timestamp: false,
            },
        );
        assert!(matches!(big_cms_resp, WorkerResponse::Error { .. }));

        // Oversized signed output (1.8 MiB raw -> 2.4 MiB base64 > 2 MiB IPC frame) returns compact Error.
        crate::kalkan_ffi::tests::reset_mock_state(|st| {
            st.sign_data_output = vec![0xAA; 1_800 * 1024];
        });
        let oversized_out = dispatch_on_engine_thread(
            &mut engine,
            WorkerRequest::SignCms {
                v: IPC_PROTOCOL_VERSION,
                payload_b64: BASE64_STD.encode(b"small"),
                detached: false,
                with_timestamp: false,
            },
        );
        assert!(
            matches!(oversized_out, WorkerResponse::Error { ref message, .. } if message.contains("2 MiB IPC frame limit"))
        );
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn write_response_with_oversized_fallback_sends_compact_error_frame() {
        let huge = WorkerResponse::signed("A".repeat(MAX_IPC_FRAME_BYTES + 100), None);
        let mut wire = Vec::new();
        write_response_with_oversized_fallback(&mut wire, &huge).await.unwrap();
        let len = usize::try_from(u32::from_be_bytes(wire[..4].try_into().unwrap())).unwrap();
        assert_eq!(len, wire.len() - 4);
        let decoded: WorkerResponse = serde_json::from_slice(&wire[4..]).unwrap();
        assert!(matches!(decoded, WorkerResponse::Error { ref message, .. } if message.contains("exceeds 2 MiB")));
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn signing_enabled_fails_closed_when_library_or_keystore_unavailable() {
        let _lock = crate::kalkan_ffi::tests::TEST_ENGINE_LOCK.lock().await;
        let cfg = KalkanRuntimeConfig {
            library_path: PathBuf::from("/nonexistent/libkalkancryptwr-64.so"),
            signing: KalkanSigningConfig {
                enabled: true,
                key_path: Some(PathBuf::from("/nonexistent/key.p12")),
                key_password_file: Some(PathBuf::from("/nonexistent/pass.txt")),
                key_alias: None,
                tsa_url: None,
            },
            ..Default::default()
        };
        let err = EngineHandle::spawn(cfg).err().unwrap();
        assert_ne!(err.to_string(), "");
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn dedicated_engine_thread_answers_health_lock_free() {
        let _lock = crate::kalkan_ffi::tests::TEST_ENGINE_LOCK.lock().await;
        let cfg = KalkanRuntimeConfig {
            library_path: PathBuf::from("/nonexistent/libkalkancryptwr-64.so"),
            ..Default::default()
        };
        let (handle, thread) = EngineHandle::spawn(cfg).unwrap();
        let resp = handle.dispatch(WorkerRequest::Health { v: IPC_PROTOCOL_VERSION }).await;
        assert!(matches!(
            resp,
            WorkerResponse::Healthy {
                v: IPC_PROTOCOL_VERSION,
                library_loaded: false,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: false,
                tsa_configured: false,
            }
        ));
        drop(handle);
        tokio::task::spawn_blocking(move || thread.join().unwrap()).await.unwrap();
    }

    #[cfg(unix)]
    struct TempDirGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    #[expect(clippy::expect_used, reason = "unit test timeout assertion")]
    #[tokio::test]
    async fn serve_unix_enforces_lock_answers_health_handles_overload_and_drains_cleanly() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::net::UnixStream;

        let _lock = crate::kalkan_ffi::tests::TEST_ENGINE_LOCK.lock().await;
        let nonce =
            u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() & 0xFFFF_FFFF).unwrap_or(0);
        // Keep path short so it stays well within macOS 104-byte `sun_path` limit.
        let dir = std::env::temp_dir().join(format!("uk-{}-{nonce:x}", std::process::id()));
        let _dir_guard = TempDirGuard(dir.clone());
        let sock_path = dir.join("k.sock");

        let cfg = KalkanRuntimeConfig {
            library_path: PathBuf::from("/nonexistent/libkalkancryptwr-64.so"),
            ..Default::default()
        };
        let (engine, ffi_thread) = EngineHandle::spawn(cfg).unwrap();
        let dup_engine = engine.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let sock_for_server = sock_path.clone();
        let server_task = tokio::spawn(async move {
            serve_unix_with_shutdown(
                sock_for_server,
                engine,
                async {
                    let _ = shutdown_rx.await;
                },
                Duration::from_millis(200),
            )
            .await
        });

        // Wait until UDS listener is bound.
        let mut ready = false;
        for _ in 0..50 {
            if sock_path.exists() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready, "UDS socket did not appear");

        // Socket permissions MUST be strictly 0600.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // A second worker attempting to bind the same socket MUST fail on flock!
        let dup_res =
            serve_unix_with_shutdown(sock_path.clone(), dup_engine, std::future::pending(), Duration::from_millis(50))
                .await;
        assert!(dup_res.is_err(), "second worker must fail lockfile acquisition");

        // Health request over live UDS must succeed cleanly.
        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        let frame = serde_json::to_vec(&WorkerRequest::Health { v: IPC_PROTOCOL_VERSION }).unwrap();
        let frame_len = u32::try_from(frame.len()).unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut client, &frame_len.to_be_bytes()).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut client, &frame).await.unwrap();
        let mut len_buf = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut len_buf).await.unwrap();
        let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap();
        let mut resp_buf = vec![0u8; resp_len];
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut resp_buf).await.unwrap();
        let resp: WorkerResponse = serde_json::from_slice(&resp_buf).unwrap();
        assert!(matches!(
            resp,
            WorkerResponse::Healthy {
                v: IPC_PROTOCOL_VERSION,
                library_loaded: false,
                crl_loaded: false,
                crl_count: 0,
                signing_ready: false,
                tsa_configured: false,
            }
        ));
        drop(client);

        // Saturate MAX_CONCURRENT_CONNECTIONS with stalled readers + fire overload connections;
        // accept loop MUST NOT head-of-line stall and must answer overloaded peers with Error.
        let mut stalled = Vec::with_capacity(MAX_CONCURRENT_CONNECTIONS);
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            stalled.push(UnixStream::connect(&sock_path).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut overloaded = UnixStream::connect(&sock_path).await.unwrap();
        let mut ov_len = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncReadExt::read_exact(&mut overloaded, &mut ov_len))
            .await
            .expect("overloaded peer must receive rejection promptly")
            .unwrap();
        let mut ov_buf = vec![0u8; usize::try_from(u32::from_be_bytes(ov_len)).unwrap()];
        tokio::io::AsyncReadExt::read_exact(&mut overloaded, &mut ov_buf).await.unwrap();
        let ov_resp: WorkerResponse = serde_json::from_slice(&ov_buf).unwrap();
        assert!(matches!(ov_resp, WorkerResponse::Error { ref message, .. } if message.contains("overloaded")));

        let _ = shutdown_tx.send(());
        let serve_res = tokio::time::timeout(Duration::from_secs(3), server_task).await.unwrap().unwrap();
        assert!(serve_res.is_ok(), "serve_unix_with_shutdown failed: {serve_res:?}");
        assert!(!sock_path.exists(), "socket file must be unlinked on shutdown");

        drop(stalled);
        tokio::task::spawn_blocking(move || ffi_thread.join().unwrap()).await.unwrap();
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore)]
    #[expect(clippy::expect_used, reason = "unit test timeout assertion")]
    #[tokio::test]
    async fn wait_for_peer_eof_detects_client_disconnect_promptly() {
        use tokio::net::UnixStream;

        let (server_side, client_side) = UnixStream::pair().unwrap();
        let eof_task = tokio::spawn(async move {
            wait_for_peer_eof(&server_side).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!eof_task.is_finished(), "wait_for_peer_eof must remain pending while peer is connected");
        drop(client_side);
        tokio::time::timeout(Duration::from_secs(2), eof_task)
            .await
            .expect("wait_for_peer_eof must complete promptly on peer disconnect")
            .unwrap();
    }
}
