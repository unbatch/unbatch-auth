# Kazakhstan NCA EDS Browser Client Flows (`feature = "kz"`)

This guide shows practical TypeScript / JavaScript browser integration for both Kazakhstan NCA EDS
login flows supported by `unbatch-auth`:

1. **Desktop NCALayer / OpenNCALayer** (`wss://127.0.0.1:13579`, `kz.gov.pki.knca.basics` module)
2. **eGov Mobile QR** (`mobileSign:...` QR code + polling + `exchange_token`)

All browser `POST` calls to `/auth/kz/*` MUST send `credentials: "include"` and a CSRF header
(`X-Requested-With: fetch` or double-submit `X-CSRF-Token`) from an origin listed in
`AuthHttpConfig::allowed_origins`.

---

## 1. Desktop NCALayer / OpenNCALayer Login

Both the official NCA RK **NCALayer** desktop client and the pure-Rust **OpenNCALayer** desktop client
expose the same local WebSocket protocol on `wss://127.0.0.1:13579`.

### Protocol Flow

1. `POST /auth/kz/ncalayer/challenge` → receive `{ challenge_id, payload_b64, expires_at }`.
2. Open WebSocket to `wss://127.0.0.1:13579`, wait for the initial version banner, and invoke
   `kz.gov.pki.knca.basics` `sign` (`format: "cms"`, `encapsulate: true`) filtering strictly to
   **authentication keys** (`extKeyUsageOids: ["1.3.6.1.5.5.7.3.2"]` — `id-kp-clientAuth`).
3. `POST /auth/kz/ncalayer/verify` with `{ challenge_id, cms_b64 }` → server verifies CMS, revocation,
   key usage, and binds the certificate, returning `Principal` and setting `Set-Cookie: unbatch_sid=...`.

### TypeScript Implementation

```ts
export interface Principal {
  user_id: string;
  subject: string;
  username: string;
  display_name?: string;
  email?: string;
  groups: string[];
  roles: string[];
  attributes: Record<string, string>;
  auth_method: string;
  amr: string[];
  amr_verified_at: Record<string, number>;
  session_id: string;
  authenticated_at: number;
  expires_at: number;
}

interface ChallengeResponse {
  challenge_id: string;
  payload_b64: string;
  expires_at: number;
}

/**
 * Signs `payloadB64` via local NCALayer / OpenNCALayer (`wss://127.0.0.1:13579`)
 * using the `kz.gov.pki.knca.basics` module filtered to `AUTH` (`clientAuth`) keys.
 */
export function signCmsWithNcaLayer(
  payloadB64: string,
  opts: { wsUrl?: string; timeoutMs?: number; locale?: "ru" | "kk" | "en" } = {},
): Promise<string> {
  const wsUrl = opts.wsUrl ?? "wss://127.0.0.1:13579";
  const timeoutMs = opts.timeoutMs ?? 90_000;
  const locale = opts.locale ?? "ru";

  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let settled = false;
    let requestSent = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close();
      }
      fn();
    };

    const timer = window.setTimeout(() => {
      finish(() => reject(new Error("NCALayer signing timed out")));
    }, timeoutMs);

    ws.onerror = () => {
      finish(() => reject(new Error(`Could not connect to NCALayer on ${wsUrl}`)));
    };

    ws.onclose = () => {
      finish(() => reject(new Error("NCALayer closed the connection before returning a signature")));
    };

    ws.onmessage = (event: MessageEvent<string>) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(event.data);
      } catch {
        finish(() => reject(new Error("Invalid JSON response from NCALayer")));
        return;
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        finish(() => reject(new Error("Invalid JSON response from NCALayer")));
        return;
      }
      const msg = parsed as Record<string, unknown>;

      // First message on connect is NCALayer's version banner (`{ result: { version: "..." } }`).
      if (!requestSent) {
        requestSent = true;
        ws.send(
          JSON.stringify({
            module: "kz.gov.pki.knca.basics",
            method: "sign",
            args: {
              allowedStorages: ["PKCS12", "AKKaztokenStore", "AKKZIDCardStore", "AKEToken72KStore"],
              format: "cms",
              data: payloadB64,
              signingParams: {
                decode: true,
                encapsulate: true,
                digested: false,
                tsaProfile: null,
              },
              signerParams: {
                // Enforce AUTH certificates (`id-kp-clientAuth`) matching `KzKeyUsagePolicy::AuthOnly`.
                extKeyUsageOids: ["1.3.6.1.5.5.7.3.2"],
              },
              locale,
            },
          }),
        );
        return;
      }

      const status = msg.status;
      // NCALayer `kz.gov.pki.knca.basics` returns `body.result` as a single Base64 string
      // for single-document `data` (and `string[]` for multi-document / some wrappers).
      // Checking `Array.isArray` avoids indexing char 0 (`"M"`) of a plain string!
      const rawResult = (msg.body as { result?: string | string[] } | undefined)?.result;
      const cms = Array.isArray(rawResult) ? rawResult[0] : rawResult;
      if (status === true && typeof cms === "string" && cms.length > 0) {
        finish(() => resolve(cms));
        return;
      }

      const reason = typeof msg.message === "string" ? msg.message : "Signing cancelled or rejected by NCALayer";
      finish(() => reject(new Error(reason)));
    };
  });
}

/**
 * Full desktop NCALayer login flow against `unbatch-auth`.
 */
export async function loginWithNcaLayer(authBase = "/auth"): Promise<Principal> {
  // 1. Request single-use server challenge
  const chResp = await fetch(`${authBase}/kz/ncalayer/challenge`, {
    method: "POST",
    credentials: "include",
    headers: { "X-Requested-With": "fetch" },
  });
  if (!chResp.ok) {
    throw new Error(`Failed to create NCALayer challenge (HTTP ${chResp.status})`);
  }
  const challenge: ChallengeResponse = await chResp.json();

  // 2. Ask local NCALayer / OpenNCALayer to sign the canonical JSON challenge
  const cmsB64 = await signCmsWithNcaLayer(challenge.payload_b64);

  // 3. Submit signed CMS to establish the HttpOnly session cookie
  const verifyResp = await fetch(`${authBase}/kz/ncalayer/verify`, {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "fetch",
    },
    body: JSON.stringify({
      challenge_id: challenge.challenge_id,
      cms_b64: cmsB64,
    }),
  });
  if (!verifyResp.ok) {
    const problem = (await verifyResp.json().catch(() => null)) as { detail?: string } | null;
    throw new Error(problem?.detail ?? `NCALayer verification failed (HTTP ${verifyResp.status})`);
  }
  return verifyResp.json();
}
```

> **Note for document signing (`verify_kz_document_signature`):** When signing a business document rather
> than logging in, omit `1.3.6.1.5.5.7.3.2` and filter to a `SIGN` certificate (e.g., `extKeyUsageOids: ["1.3.6.1.5.5.7.3.4"]`
> or `keyUsage` `nonRepudiation`) matching `KzKeyUsagePolicy::SignOnly`.

---

## 2. eGov Mobile QR Login

### Protocol Flow

1. `POST /auth/kz/egov-qr/init` → receive `{ session_id, qr_uri, expires_at, exchange_token }`.
   - Keep `exchange_token` **strictly in memory** (never embed it in the QR code or URL query).
2. Render `qr_uri` (e.g., `mobileSign:https://app.example.kz/auth/kz/egov-qr/{id}/meta`) using any
   client-side QR library (such as `qrcode`).
   - Make sure `KzConfig::public_base_url` is set to a publicly reachable HTTPS URL so the eGov Mobile
     app can call `GET /meta`, `GET /data`, and `PUT /data`.
3. Poll `GET /auth/kz/egov-qr/{id}/status` every 1.5–2 seconds until `status` becomes `"verified"`
   or `"rejected"`, or until `expires_at` / user cancellation (`AbortController`).
4. When `status === "verified"`, call `POST /auth/kz/egov-qr/{id}/exchange` with `{ exchange_token }`
   to atomically receive the `HttpOnly` session cookie and `Principal`.

### TypeScript Implementation

```ts
interface EgovQrInitResponse {
  session_id: string;
  qr_uri: string;
  expires_at: number;
  exchange_token: string;
}

interface EgovQrStatusResponse {
  session_id: string;
  status: "pending" | "verified" | "rejected";
  expires_at: number;
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const onAbort = () => {
      window.clearTimeout(id);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const id = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Full eGov Mobile QR login flow with cancellation (`AbortController`) and deadline enforcement.
 */
export async function loginWithEgovQr(
  onQrReady: (qrUri: string, expiresAtUnix: number) => void,
  opts: { authBase?: string; pollIntervalMs?: number; maxWaitMs?: number; signal?: AbortSignal } = {},
): Promise<Principal> {
  const authBase = opts.authBase ?? "/auth";
  const pollIntervalMs = opts.pollIntervalMs ?? 2_000;
  const maxWaitMs = opts.maxWaitMs ?? 180_000;
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();

  if (opts.signal) {
    if (opts.signal.aborted) controller.abort();
    else opts.signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  try {
    // 1. Initialize QR session (returns browser-bound `exchange_token`)
    const initResp = await fetch(`${authBase}/kz/egov-qr/init`, {
      method: "POST",
      credentials: "include",
      headers: { "X-Requested-With": "fetch" },
      signal: controller.signal,
    });
    if (!initResp.ok) {
      throw new Error(`Failed to initialize eGov QR session (HTTP ${initResp.status})`);
    }
    const session: EgovQrInitResponse = await initResp.json();
    onQrReady(session.qr_uri, session.expires_at);

    // 2. Poll status until verified, rejected, server-side expiry (401), local cap, or abort.
    // Use a local wall-clock cap (not raw `session.expires_at * 1000` alone) so client clock skew
    // ahead of the server cannot abort polling before the first request.
    const startedAt = Date.now();
    const serverRemainingMs = session.expires_at * 1000 - startedAt;
    const effectiveWaitMs =
      serverRemainingMs > 0 ? Math.min(serverRemainingMs + 5_000, maxWaitMs) : maxWaitMs;
    const deadlineMs = startedAt + effectiveWaitMs;
    let nextDelayMs = pollIntervalMs;

    while (Date.now() < deadlineMs) {
      await sleep(Math.min(nextDelayMs, Math.max(0, deadlineMs - Date.now())), controller.signal);
      nextDelayMs = pollIntervalMs;
      if (Date.now() >= deadlineMs) {
        break;
      }

      const statusResp = await fetch(
        `${authBase}/kz/egov-qr/${encodeURIComponent(session.session_id)}/status`,
        {
          method: "GET",
          credentials: "include",
          signal: controller.signal,
        },
      );
      if (statusResp.status === 401) {
        throw new Error("eGov QR session expired");
      }
      if (statusResp.status === 429) {
        const retryAfterSec = Number(statusResp.headers.get("Retry-After") ?? "2");
        nextDelayMs =
          Number.isFinite(retryAfterSec) && retryAfterSec > 0 ? retryAfterSec * 1000 : pollIntervalMs;
        continue;
      }
      if (!statusResp.ok) {
        throw new Error(`Status polling failed (HTTP ${statusResp.status})`);
      }
      const statusData: EgovQrStatusResponse = await statusResp.json();

      if (statusData.status === "rejected") {
        throw new Error("Signature verification rejected");
      }
      if (statusData.status === "verified") {
        // 3. Atomically exchange browser-bound `exchange_token` for the session cookie
        const exResp = await fetch(
          `${authBase}/kz/egov-qr/${encodeURIComponent(session.session_id)}/exchange`,
          {
            method: "POST",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-Requested-With": "fetch",
            },
            body: JSON.stringify({ exchange_token: session.exchange_token }),
            signal: controller.signal,
          },
        );
        if (!exResp.ok) {
          const problem = (await exResp.json().catch(() => null)) as { detail?: string } | null;
          throw new Error(problem?.detail ?? `eGov QR exchange failed (HTTP ${exResp.status})`);
        }
        return exResp.json();
      }
    }

    throw new Error("eGov QR login timed out before scanning");
  } finally {
    opts.signal?.removeEventListener("abort", onExternalAbort);
  }
}
```
