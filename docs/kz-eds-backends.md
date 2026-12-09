# Kazakhstan NCA EDS (`feature = "kz"`) Verification Backends

`unbatch-auth` decouples the authentication protocol (structured v1 JSON challenges, single-use
atomic replay defense, origin binding, mod-11 IIN/BIN validation, BIN allowlists, NCALayer and
eGov Mobile QR flows, and CEF audit) from the underlying cryptographic verification engine via the
[`KzEdsVerifier`](../crates/unbatch-auth/src/providers/kz/mod.rs) trait.

---

## 1. Backend Comparison

| Backend | Implementation | Language / License | Platforms | Certified KZ СКЗИ? | Recommended Use Case |
|---|---|---|---|---|---|
| **OpenNCALayer (`oncl-server`)** | `OpenNcaLayerHttpVerifier` | 100% Pure Rust (`Apache-2.0`) | Linux, Windows, macOS | **No** (independent OSS project) | Dev, CI, cross-platform B2B / commercial SaaS & on-prem deployments wanting zero proprietary `.so` / C FFI |
| **OpenNCALayer (`oncl-core` SDK)** | Custom in-process `KzEdsVerifier` wrapper | 100% Pure Rust (`Apache-2.0`) | Linux, Windows, macOS | **No** (independent OSS project) | Embedded single-binary deployments where an extra HTTP sidecar is undesirable |
| **KalkanCrypt (`unbatch-kalkan-worker`)** | `KalkanWorkerVerifier` over Unix socket | Official NCA RK C `.so` isolated in separate process | Linux `x86_64` | **Yes** (official NCA RK KalkanCrypt) | Kazakhstan B2G / АИК ГТС РК / regulated deployments explicitly mandating certified СКЗИ |
| **NCANode** | `NcaNodeVerifier` over HTTP | Java (existing customer deployment) | Linux / JVM | Uses KalkanCrypt internally | Drop-in integration with an already-deployed customer NCANode service |
| **MockKzVerifier** | `MockKzVerifier` (`feature = "test-utils"`) | Pure Rust | All | N/A | Air-gapped unit & integration tests |

---

## 2. Using OpenNCALayer (`oncl-server`) Instead of KalkanCrypt

[OpenNCALayer](https://github.com/arynyklas/OpenNCALayer) provides both:
- A drop-in desktop replacement for NCALayer (`wss://127.0.0.1:13579`, compatible with our `/auth/kz/ncalayer/*` browser flow without changes).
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

### Embedding `oncl-core` In-Process (Optional)

Because `oncl-core` is distributed from GitHub (`https://github.com/arynyklas/OpenNCALayer`, not crates.io),
`unbatch-auth` does not add a git dependency directly so that `unbatch-auth` stays crates.io-publishable.
Products that want zero-sidecar in-process Rust verification can add `oncl-core` to their own `Cargo.toml`:

```toml
oncl-core = { git = "https://github.com/arynyklas/OpenNCALayer", tag = "v0.1.3", features = ["xml"] }
```

and implement `unbatch_auth::providers::kz::KzEdsVerifier` around `oncl_core::Engine` + `ValidationServices`
(executing CPU-bound verification inside `tokio::task::spawn_blocking`).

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

> **Note:** Set `UNBATCH_KALKAN_OCSP_URL` to your NCA RK OCSP responder (or internal OCSP proxy) when using
> `RevocationMode::Ocsp` or `RevocationMode::OcspWithCrlFallback`. Disabling revocation checks (`DisabledForTests`)
> is rejected by default on the worker unless `UNBATCH_KALKAN_ALLOW_DISABLED_REVOCATION=1` is explicitly set in
> non-production test environments.

And connect your application using `KalkanWorkerVerifier`:

```rust
use std::sync::Arc;
use unbatch_auth::providers::kz::kalkan_ipc::{KalkanWorkerConfig, KalkanWorkerVerifier};

let verifier = Arc::new(KalkanWorkerVerifier::new(
    KalkanWorkerConfig::new("/run/unbatch/kalkan.sock"),
));
```

Because `unbatch-kalkan-worker` runs in a separate process with `0600` Unix socket permissions and a
strict 2 MiB IPC frame limit, any crash inside proprietary `libkalkancryptwr-64.so` is isolated to
the worker and immediately recovered by systemd/Docker without affecting the main server.
