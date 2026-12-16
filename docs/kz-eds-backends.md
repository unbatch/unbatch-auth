# Kazakhstan NCA EDS (`feature = "kz"`) Verification Backends

`unbatch-auth` decouples the authentication protocol (structured v1 JSON challenges, single-use
atomic replay defense, origin binding, mod-11 IIN/BIN validation, BIN allowlists, NCALayer and
eGov Mobile QR flows, document signature verification, and CEF audit) from the underlying
cryptographic verification engine via the [`KzEdsVerifier`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/src/providers/kz/mod.rs) trait.

Every backend receives a single per-call [`KzVerifyOptions`](https://github.com/unbatch/unbatch-auth/blob/main/crates/unbatch-auth/src/providers/kz/mod.rs)
policy (`policy: KzKeyUsagePolicy`, `revocation_mode: RevocationMode`, `fail_closed_revocation: bool`),
eliminating split-brain configuration between `AuthService` and the backend adapter.

---

## 1. Backend Comparison

| Backend | Implementation | Language / License | Platforms | Certified KZ СКЗИ? | Recommended Use Case |
|---|---|---|---|---|---|
| **OpenNCALayer (`oncl-server`)** | `OpenNcaLayerHttpVerifier` | 100% Pure Rust (`Apache-2.0`) | Linux, Windows, macOS | **No** (independent OSS project) | Dev, CI, cross-platform B2B / commercial SaaS & on-prem deployments wanting zero proprietary `.so` / C FFI |
| **OpenNCALayer (`oncl-core` SDK)** | Custom in-process `KzEdsVerifier` wrapper | 100% Pure Rust (`Apache-2.0`) | Linux, Windows, macOS | **No** (independent OSS project) | Embedded single-binary deployments where an extra HTTP sidecar is undesirable |
| **KalkanCrypt (`unbatch-kalkan-worker`)** | `KalkanWorkerVerifier` over Unix socket | Official NCA RK C `.so` isolated in separate process | Linux `x86_64` | **Yes** (official NCA RK KalkanCrypt) | Kazakhstan B2G / АИК ГТС РК / regulated deployments explicitly mandating certified СКЗИ |
| **NCANode** | `NcaNodeVerifier` over HTTP | Java (existing customer deployment) | Linux / JVM | Uses KalkanCrypt internally | Drop-in integration with an already-deployed customer NCANode service |
| **MockKzVerifier** | `MockKzVerifier` (`feature = "test-utils"`) | Pure Rust | All | N/A | Air-gapped unit & integration tests (NEVER use in production) |

All three production backends (`OpenNcaLayerHttpVerifier`, `KalkanWorkerVerifier`, `NcaNodeVerifier`) share
the same pure-Rust ASN.1 BER→DER canonicalizer, CMS `SignedData` inspector, XMLDSig anti-XSW validator,
and NCA Subject DN parser via `unbatch-auth`'s internal `kz-parse` feature, eliminating parser differentials
across backends.

---

## 2. Using OpenNCALayer (`oncl-server`) Instead of KalkanCrypt

[OpenNCALayer](https://github.com/arynyklas/OpenNCALayer) provides both:
- A drop-in desktop replacement for NCALayer (`wss://127.0.0.1:13579`, compatible with our `/auth/kz/ncalayer/*` browser flow without changes — see [`docs/kz-client-flows.md`](kz-client-flows.md)).
- **`oncl-server`**, a hardened standalone pure-Rust HTTP verification service (`POST /v1/operations`, per-token ACLs, explicit `Host` validation, bounded memory/temp quotas, GOST 34.10-2015 / 34.10-2004 / RSA + CAdES/XMLDSig + OCSP/CRL).

### Setup with `OpenNcaLayerHttpVerifier`

1. Provision a dedicated operator token on `oncl-server` with least-privilege `actions = ["verify"]`:
   ```sh
   oncl-server token-create --directory /private/oncl-operator --name unbatch-auth.token
   ```
2. Configure `OpenNcaLayerHttpVerifier` in your application:
   ```rust
   use std::sync::Arc;
   use unbatch_auth::SecretString;
   use unbatch_auth::providers::kz::openncalayer::{OpenNcaLayerConfig, OpenNcaLayerHttpVerifier};

   let oncl_cfg = OpenNcaLayerConfig::new(
       "http://127.0.0.1:13579",
       SecretString::new(std::env::var("ONCL_BEARER_TOKEN")?),
   )
   .with_host_header("127.0.0.1:13579");

   let verifier = Arc::new(OpenNcaLayerHttpVerifier::new(oncl_cfg)?);
   ```

> Non-loopback plain `http://` URLs are rejected by default (`allow_insecure_http = false`); use `https://`
> (with optional `extra_ca_pem`) whenever `oncl-server` is not on localhost.

### Embedding `oncl-core` In-Process (Optional)

Because `oncl-core` is distributed from GitHub (`https://github.com/arynyklas/OpenNCALayer`, not crates.io),
`unbatch-auth` does not add a git dependency directly so that `unbatch-auth` stays crates.io-publishable.
Products that want zero-sidecar in-process Rust verification can add `oncl-core` to their own `Cargo.toml`:

```toml
oncl-core = { git = "https://github.com/arynyklas/OpenNCALayer", tag = "v0.1.3", features = ["xml"] }
```

and implement `unbatch_auth::providers::kz::KzEdsVerifier` (accepting `KzVerifyOptions` on `verify_cms`
and `verify_xml`, executing CPU-bound verification inside `tokio::task::spawn_blocking`).

> **Compliance Notice:** As documented in [OpenNCALayer's README](https://github.com/arynyklas/OpenNCALayer),
> OpenNCALayer is an independent Apache-2.0 implementation and is **not** a certified СКЗИ in the
> Republic of Kazakhstan. Verify whether your customer's procurement/security policy permits an
> open-source verifier or mandates official certified KalkanCrypt (`unbatch-kalkan-worker`).

---

## 3. Using Official KalkanCrypt (`unbatch-kalkan-worker`)

When B2G compliance requires official `libkalkancryptwr-64.so`, run the isolated worker process:

```sh
UNBATCH_KALKAN_SOCKET=/run/unbatch/kalkan.sock \
UNBATCH_KALKAN_LIB=/opt/kalkan/libkalkancryptwr-64.so \
UNBATCH_KALKAN_CA_DIR=/etc/unbatch/nca-ca \
UNBATCH_KALKAN_CRL_DIR=/var/lib/unbatch/nca-crl \
UNBATCH_KALKAN_OCSP_URL=http://ocsp.pki.gov.kz \
  unbatch-kalkan-worker
```

> **Notes:**
> - Set `UNBATCH_KALKAN_OCSP_URL` to your NCA RK OCSP responder (or internal OCSP proxy) when using
>   `RevocationMode::Ocsp` or `RevocationMode::OcspWithCrlFallback`.
> - `UNBATCH_KALKAN_CA_DIR` classifies Root vs Intermediate CAs directly from ASN.1 `BasicConstraints`
>   and `issuer == subject` (following symlinks for Kubernetes ConfigMap mounts) and refuses to start if
>   zero Root CAs are loaded.
> - `UNBATCH_KALKAN_CRL_DIR` indexes and checks **every** `.crl` file (base + delta CRLs) so a revocation
>   in a delta CRL is never masked by an older base CRL.
> - Disabling revocation checks (`RevocationMode::DisabledForTests`) is rejected by default on the worker
>   unless `UNBATCH_KALKAN_ALLOW_DISABLED_REVOCATION=1` is explicitly set in non-production test environments.

Connect your application using `KalkanWorkerVerifier`:

```rust
use std::sync::Arc;
use unbatch_auth::providers::kz::kalkan_ipc::{KalkanWorkerConfig, KalkanWorkerVerifier};

let verifier = Arc::new(KalkanWorkerVerifier::new(
    KalkanWorkerConfig::new("/run/unbatch/kalkan.sock"),
));
```

Because `unbatch-kalkan-worker` runs in a separate process with `0600` Unix socket permissions, an
exclusive `flock` lockfile, `SO_PEERCRED` UID enforcement, and a strict 2 MiB IPC frame limit, any crash
inside proprietary `libkalkancryptwr-64.so` is isolated to the worker and immediately recovered by the
process supervisor without affecting the host server. Its FFI harness is continuously verified under
Miri (`-Zmiri-strict-provenance`) in CI.

---

## 4. Using Local NCANode v3 (`NcaNodeVerifier`)

```rust
use std::sync::Arc;
use unbatch_auth::providers::kz::ncanode::{NcaNodeConfig, NcaNodeVerifier};

let verifier = Arc::new(NcaNodeVerifier::new(
    NcaNodeConfig::new("http://127.0.0.1:14579").with_timeout_secs(5),
)?);
```

`NcaNodeVerifier` canonicalizes BER→DER locally before calling `POST /cms/verify`, enforces single-signer
matching and attached-CMS replay protection, validates XMLDSig anti-XSW structure before `POST /xml/verify`,
and fails closed on non-transport OCSP errors (never falling back to CRL on revoked/suspended/expired certs).
