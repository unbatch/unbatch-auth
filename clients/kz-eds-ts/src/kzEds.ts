// Zero-dependency Kazakhstan NCA EDS browser client (NCALayer / OpenNCALayer WebSocket + eGov Mobile QR)
// compatible with `unbatch-auth` (`feature = "kz"`).

import { qrToSvgPath, type QrSvgPath } from './qrSvg.js';

export const NCALAYER_WS_URL = 'wss://127.0.0.1:13579/';
export const DEFAULT_KZ_BASE_PATH = '/auth/kz';
export const CLIENT_AUTH_EKU_OID = '1.3.6.1.5.5.7.3.2';

export const DEFAULT_ALLOWED_STORAGES = [
  'PKCS12',
  'AKKaztokenStore',
  'AKKZIDCardStore',
  'AKEToken72KStore',
  'AKEToken5110Store',
  'AKJaCartaStore',
] as const;

const NCALAYER_CONNECT_TIMEOUT_MS = 6_000;
const NCALAYER_SIGN_TIMEOUT_MS = 180_000;
const EGOV_POLL_INTERVAL_MS = 2_000;
const EGOV_MAX_WAIT_MS = 180_000;

export type KzEdsLocale = 'ru' | 'kk' | 'en';

export type KzEdsErrorCode =
  | 'ncalayer_unavailable'
  | 'ncalayer_cancelled'
  | 'ncalayer_failed'
  | 'egov_expired'
  | 'egov_rejected'
  | 'http_error';

export interface ProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
  retry_after_secs?: number;
}

export class KzEdsError extends Error {
  readonly code: KzEdsErrorCode;
  readonly status?: number;
  readonly retryAfterSecs?: number;
  readonly problem?: ProblemDetails;

  constructor(
    code: KzEdsErrorCode,
    message?: string,
    opts?: { status?: number; retryAfterSecs?: number; problem?: ProblemDetails },
  ) {
    super(message ?? code);
    this.name = 'KzEdsError';
    this.code = code;
    this.status = opts?.status;
    this.retryAfterSecs = opts?.retryAfterSecs;
    this.problem = opts?.problem;
  }
}

export function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'AbortError') ||
    (err instanceof Error && err.name === 'AbortError')
  );
}

export type NcaLayerStage = 'challenge' | 'signing' | 'verifying';

export interface KzNcaLayerChallengeResponse {
  challenge_id: string;
  payload_b64: string;
  expires_at: number;
}

export type KzEgovQrStatus = 'pending' | 'verified' | 'rejected';

export interface KzEgovQrInitResponse {
  session_id: string;
  qr_uri: string;
  expires_at: number;
  exchange_token: string;
}

export interface KzEgovQrStatusResponse {
  session_id: string;
  status: KzEgovQrStatus;
  expires_at: number;
}

/** Canonical `unbatch_auth::Principal` JSON payload returned by default `unbatch-auth` Axum handlers. */
export interface KzPrincipal {
  user_id: string;
  subject: string;
  username: string;
  display_name?: string | null;
  email?: string | null;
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

export interface KzEdsEndpoints {
  ncaLayerChallenge: string;
  ncaLayerVerify: string;
  egovQrInit: string;
  egovQrStatus: (sessionId: string) => string;
  egovQrExchange: (sessionId: string) => string;
}

export interface KzEdsClientOptions {
  /** Base URL or path prefix where KZ EDS endpoints are mounted (default `"/auth/kz"`). */
  basePath?: string;
  /** Optional per-endpoint path overrides. */
  endpoints?: Partial<KzEdsEndpoints>;
  /** Custom `fetch` implementation (defaults to global `fetch`). */
  fetchImpl?: typeof fetch;
  /** `RequestCredentials` mode for browser cookie sessions (default `"include"`). */
  credentials?: RequestCredentials;
  /** Extra HTTP headers or header factory merged into requests (defaults to `{ "X-Requested-With": "fetch" }`). */
  headers?: Record<string, string> | (() => Record<string, string>);
}

export interface KzEdsTransport<TAuth = KzPrincipal> {
  ncaLayerChallenge(opts?: { signal?: AbortSignal }): Promise<KzNcaLayerChallengeResponse>;
  ncaLayerVerify(challengeId: string, cmsB64: string, opts?: { signal?: AbortSignal }): Promise<TAuth>;
  egovQrInit(opts?: { signal?: AbortSignal }): Promise<KzEgovQrInitResponse>;
  egovQrStatus(sessionId: string, opts?: { signal?: AbortSignal }): Promise<KzEgovQrStatusResponse>;
  egovQrExchange(sessionId: string, exchangeToken: string, opts?: { signal?: AbortSignal }): Promise<TAuth>;
}

interface NcaLayerBasicsResponse {
  status?: boolean;
  code?: string | number;
  message?: string;
  body?: {
    result?: string | string[];
  };
  responseObject?: string;
  result?: {
    version?: string;
  };
}

/** Normalize raw CMS output from NCALayer (strip optional PEM headers and whitespace). */
export function normalizeCmsBase64(raw: string): string {
  return raw
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '')
    .trim();
}

export interface BuildNcaLayerSignRequestOptions {
  locale?: KzEdsLocale;
  allowedStorages?: readonly string[];
  /** Extended Key Usage OIDs filter (defaults to `id-kp-clientAuth` `['1.3.6.1.5.5.7.3.2']`). */
  extKeyUsageOids?: readonly string[];
  /** Whether to embed the signed payload inside the CMS (`true` for login, `false` for detached document signing). Defaults to `true`. */
  encapsulate?: boolean;
}

/** Build the standard NCALayer `kz.gov.pki.knca.basics` CMS sign payload. */
export function buildNcaLayerSignRequest(
  payloadB64: string,
  optsOrLocale: KzEdsLocale | BuildNcaLayerSignRequestOptions = 'ru',
) {
  const opts: BuildNcaLayerSignRequestOptions =
    typeof optsOrLocale === 'string' ? { locale: optsOrLocale } : optsOrLocale;
  const locale = opts.locale ?? 'ru';
  const allowedStorages = opts.allowedStorages ? [...opts.allowedStorages] : [...DEFAULT_ALLOWED_STORAGES];
  const extKeyUsageOids = opts.extKeyUsageOids ? [...opts.extKeyUsageOids] : [CLIENT_AUTH_EKU_OID];
  const encapsulate = opts.encapsulate ?? true;

  return {
    module: 'kz.gov.pki.knca.basics',
    method: 'sign',
    args: {
      allowedStorages,
      format: 'cms',
      data: payloadB64,
      signingParams: {
        decode: true,
        encapsulate,
        digested: false,
        tsaProfile: null,
      },
      signerParams: {
        extKeyUsageOids,
        chain: [],
      },
      locale,
    },
  };
}

/** Validate an eGov Mobile deep-link URI before binding it to an anchor `href`. */
export function isSafeEgovDeepLink(uri: string): boolean {
  const trimmed = uri.trim();
  return /^mobileSign:https?:\/\//i.test(trimmed) || /^https:\/\//i.test(trimmed);
}

export interface SignNcaLayerOptions {
  locale?: KzEdsLocale;
  allowedStorages?: readonly string[];
  extKeyUsageOids?: readonly string[];
  encapsulate?: boolean;
  wsUrl?: string;
  signal?: AbortSignal;
  connectTimeoutMs?: number;
  signTimeoutMs?: number;
  WebSocketImpl?: typeof WebSocket;
}

/** Connect to local NCALayer / OpenNCALayer desktop over WebSocket and sign a Base64 payload. */
export function signWithNcaLayer(payloadB64: string, opts: SignNcaLayerOptions = {}): Promise<string> {
  const {
    locale = 'ru',
    allowedStorages,
    extKeyUsageOids,
    encapsulate = true,
    wsUrl = NCALAYER_WS_URL,
    signal,
    connectTimeoutMs = NCALAYER_CONNECT_TIMEOUT_MS,
    signTimeoutMs = NCALAYER_SIGN_TIMEOUT_MS,
    WebSocketImpl = typeof WebSocket !== 'undefined' ? WebSocket : undefined,
  } = opts;

  if (signal?.aborted) {
    return Promise.reject(new DOMException('Aborted', 'AbortError'));
  }
  if (!WebSocketImpl) {
    return Promise.reject(new KzEdsError('ncalayer_unavailable'));
  }

  return new Promise<string>((resolve, reject) => {
    let settled = false;
    let opened = false;
    let ws: WebSocket;

    try {
      ws = new WebSocketImpl(wsUrl);
    } catch {
      reject(new KzEdsError('ncalayer_unavailable'));
      return;
    }

    const cleanup = () => {
      clearTimeout(connectTimer);
      clearTimeout(signTimer);
      signal?.removeEventListener('abort', onAbort);
      try {
        if (ws.readyState === WebSocketImpl.OPEN || ws.readyState === WebSocketImpl.CONNECTING) {
          ws.close();
        }
      } catch {
        // ignore close errors
      }
    };

    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn();
    };

    const onAbort = () => {
      done(() => reject(new DOMException('Aborted', 'AbortError')));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    const connectTimer = setTimeout(() => {
      if (!opened) done(() => reject(new KzEdsError('ncalayer_unavailable')));
    }, connectTimeoutMs);

    const signTimer = setTimeout(() => {
      done(() => reject(new KzEdsError('ncalayer_failed', 'NCALayer signing timed out')));
    }, signTimeoutMs);

    ws.onopen = () => {
      opened = true;
      clearTimeout(connectTimer);
      try {
        ws.send(
          JSON.stringify(
            buildNcaLayerSignRequest(payloadB64, {
              locale,
              allowedStorages,
              extKeyUsageOids,
              encapsulate,
            }),
          ),
        );
      } catch (e) {
        done(() => reject(new KzEdsError('ncalayer_failed', e instanceof Error ? e.message : String(e))));
      }
    };

    ws.onerror = () => {
      done(() => reject(new KzEdsError(opened ? 'ncalayer_failed' : 'ncalayer_unavailable')));
    };

    ws.onclose = () => {
      if (!settled) {
        done(() => reject(new KzEdsError(opened ? 'ncalayer_failed' : 'ncalayer_unavailable')));
      }
    };

    ws.onmessage = (ev) => {
      let msg: NcaLayerBasicsResponse;
      try {
        const parsed = JSON.parse(String(ev.data)) as unknown;
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
          return;
        }
        msg = parsed as NcaLayerBasicsResponse;
      } catch {
        return;
      }

      // Ignore NCALayer initial version handshake banner: `{ "result": { "version": "1.4" } }`
      if (
        msg.result?.version &&
        msg.status === undefined &&
        msg.body === undefined &&
        msg.responseObject === undefined
      ) {
        return;
      }

      if (msg.status === true || (String(msg.code) === '200' && msg.responseObject)) {
        const rawResult = msg.body?.result ?? msg.responseObject;
        const first = Array.isArray(rawResult) ? rawResult[0] : rawResult;
        const cms = typeof first === 'string' ? normalizeCmsBase64(first) : '';
        if (!cms) {
          done(() => reject(new KzEdsError('ncalayer_failed', 'NCALayer returned an empty signature')));
          return;
        }
        done(() => resolve(cms));
        return;
      }

      const lowerMsg = (msg.message ?? '').toLowerCase();
      if (lowerMsg.includes('cancel')) {
        done(() => reject(new KzEdsError('ncalayer_cancelled')));
        return;
      }
      done(() => reject(new KzEdsError('ncalayer_failed', msg.message || 'NCALayer signing failed')));
    };
  });
}

function normalizeBasePath(basePath: string): string {
  const trimmed = basePath.trim().replace(/\/+$/, '');
  return trimmed.length > 0 ? trimmed : DEFAULT_KZ_BASE_PATH;
}

export function buildKzEdsEndpoints(basePath = DEFAULT_KZ_BASE_PATH, overrides?: Partial<KzEdsEndpoints>): KzEdsEndpoints {
  const base = normalizeBasePath(basePath);
  return {
    ncaLayerChallenge: overrides?.ncaLayerChallenge ?? `${base}/ncalayer/challenge`,
    ncaLayerVerify: overrides?.ncaLayerVerify ?? `${base}/ncalayer/verify`,
    egovQrInit: overrides?.egovQrInit ?? `${base}/egov-qr/init`,
    egovQrStatus: overrides?.egovQrStatus ?? ((id) => `${base}/egov-qr/${encodeURIComponent(id)}/status`),
    egovQrExchange: overrides?.egovQrExchange ?? ((id) => `${base}/egov-qr/${encodeURIComponent(id)}/exchange`),
  };
}

/** Default `fetch`-based HTTP transport targeting `unbatch-auth`'s `/auth/kz/*` endpoints. */
export function createFetchKzEdsTransport<TAuth = KzPrincipal>(opts: KzEdsClientOptions = {}): KzEdsTransport<TAuth> {
  const endpoints = buildKzEdsEndpoints(opts.basePath, opts.endpoints);
  const credentials = opts.credentials ?? 'include';
  const fetchFn = opts.fetchImpl ?? (typeof fetch !== 'undefined' ? fetch : undefined);

  const resolveHeaders = (hasJsonBody: boolean): Record<string, string> => {
    const custom = typeof opts.headers === 'function' ? opts.headers() : opts.headers;
    const out: Record<string, string> = {
      'X-Requested-With': 'fetch',
      ...(custom ?? {}),
    };
    if (hasJsonBody) {
      out['Content-Type'] = 'application/json';
    }
    return out;
  };

  const requestJson = async <T>(
    method: 'GET' | 'POST',
    url: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<T> => {
    if (!fetchFn) {
      throw new KzEdsError('http_error', 'Global fetch is unavailable; supply fetchImpl or a custom transport');
    }
    const hasBody = body !== undefined;
    const resp = await fetchFn(url, {
      method,
      credentials,
      headers: resolveHeaders(hasBody),
      body: hasBody ? JSON.stringify(body) : undefined,
      signal,
    });
    if (!resp.ok) {
      const retryHeader = resp.headers.get('Retry-After');
      const parsedRetry = retryHeader !== null ? Number(retryHeader) : Number.NaN;
      const retryAfterSecs = Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry : undefined;
      const problem = (await resp.json().catch(() => undefined)) as ProblemDetails | undefined;
      const message = problem?.detail || problem?.title || `HTTP ${resp.status}`;
      throw new KzEdsError('http_error', message, {
        status: resp.status,
        retryAfterSecs: retryAfterSecs ?? problem?.retry_after_secs,
        problem,
      });
    }
    return (await resp.json()) as T;
  };

  return {
    ncaLayerChallenge: (reqOpts) =>
      requestJson<KzNcaLayerChallengeResponse>('POST', endpoints.ncaLayerChallenge, undefined, reqOpts?.signal),
    ncaLayerVerify: (challenge_id, cms_b64, reqOpts) =>
      requestJson<TAuth>('POST', endpoints.ncaLayerVerify, { challenge_id, cms_b64 }, reqOpts?.signal),
    egovQrInit: (reqOpts) =>
      requestJson<KzEgovQrInitResponse>('POST', endpoints.egovQrInit, undefined, reqOpts?.signal),
    egovQrStatus: (sessionId, reqOpts) =>
      requestJson<KzEgovQrStatusResponse>('GET', endpoints.egovQrStatus(sessionId), undefined, reqOpts?.signal),
    egovQrExchange: (sessionId, exchange_token, reqOpts) =>
      requestJson<TAuth>('POST', endpoints.egovQrExchange(sessionId), { exchange_token }, reqOpts?.signal),
  };
}

export interface LoginWithNcaLayerOptions<TAuth = KzPrincipal> extends KzEdsClientOptions, SignNcaLayerOptions {
  transport?: KzEdsTransport<TAuth>;
  onStage?: (stage: NcaLayerStage) => void;
}

/** Complete end-to-end NCALayer challenge -> local sign -> backend verify flow. */
export async function loginWithNcaLayer<TAuth = KzPrincipal>(
  opts: LoginWithNcaLayerOptions<TAuth> = {},
): Promise<TAuth> {
  const transport = opts.transport ?? createFetchKzEdsTransport<TAuth>(opts);

  opts.onStage?.('challenge');
  const challenge = await transport.ncaLayerChallenge({ signal: opts.signal });
  if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');

  opts.onStage?.('signing');
  const cmsB64 = await signWithNcaLayer(challenge.payload_b64, {
    locale: opts.locale,
    allowedStorages: opts.allowedStorages,
    extKeyUsageOids: opts.extKeyUsageOids,
    encapsulate: opts.encapsulate,
    wsUrl: opts.wsUrl,
    signal: opts.signal,
    connectTimeoutMs: opts.connectTimeoutMs,
    signTimeoutMs: opts.signTimeoutMs,
    WebSocketImpl: opts.WebSocketImpl,
  });
  if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');

  opts.onStage?.('verifying');
  return transport.ncaLayerVerify(challenge.challenge_id, cmsB64, { signal: opts.signal });
}

export interface EgovQrSession {
  init: KzEgovQrInitResponse;
  svg: Pick<QrSvgPath, 'viewBoxSize' | 'path'> | null;
  safeDeepLink: string | null;
}

export interface StartEgovQrOptions<TAuth = KzPrincipal> extends KzEdsClientOptions {
  transport?: Pick<KzEdsTransport<TAuth>, 'egovQrInit'>;
  signal?: AbortSignal;
  qrBorder?: number;
}

/** Initiate a new eGov Mobile QR login session and pre-render its offline SVG QR path (preserving deep link if QR fails). */
export async function startEgovQrSession<TAuth = KzPrincipal>(
  opts: StartEgovQrOptions<TAuth> = {},
): Promise<EgovQrSession> {
  const transport = opts.transport ?? createFetchKzEdsTransport<TAuth>(opts);
  const init = await transport.egovQrInit({ signal: opts.signal });
  const safeDeepLink = isSafeEgovDeepLink(init.qr_uri) ? init.qr_uri.trim() : null;
  let svg: Pick<QrSvgPath, 'viewBoxSize' | 'path'> | null = null;
  try {
    const { viewBoxSize, path } = qrToSvgPath(init.qr_uri, opts.qrBorder);
    svg = { viewBoxSize, path };
  } catch {
    if (!safeDeepLink) {
      throw new KzEdsError('egov_rejected', 'Unable to render eGov QR code');
    }
  }
  return {
    init,
    svg,
    safeDeepLink,
  };
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function extractHttpStatus(err: unknown): number | undefined {
  if (err instanceof KzEdsError) return err.status;
  if (typeof err === 'object' && err !== null && 'status' in err) {
    const status = (err as { status?: unknown }).status;
    if (typeof status === 'number') return status;
  }
  return undefined;
}

function extractRetryAfterMs(err: unknown): number | undefined {
  if (err instanceof KzEdsError && err.retryAfterSecs !== undefined) {
    return err.retryAfterSecs * 1000;
  }
  return undefined;
}

export interface PollEgovQrOptions<TAuth = KzPrincipal> extends KzEdsClientOptions {
  transport?: Pick<KzEdsTransport<TAuth>, 'egovQrStatus' | 'egovQrExchange'>;
  signal?: AbortSignal;
  pollIntervalMs?: number;
  maxWaitMs?: number;
  onExchanging?: () => void;
}

/**
 * Poll eGov Mobile QR status until verified (and exchanged for a session), rejected, expired, or aborted.
 * Uses a clock-skew-resilient deadline and honors `429 Retry-After` backoff.
 */
export async function pollEgovQrUntilAuth<TAuth = KzPrincipal>(
  init: KzEgovQrInitResponse,
  opts: PollEgovQrOptions<TAuth> = {},
): Promise<TAuth> {
  const transport = opts.transport ?? createFetchKzEdsTransport<TAuth>(opts);
  const pollIntervalMs = opts.pollIntervalMs ?? EGOV_POLL_INTERVAL_MS;
  const maxWaitMs = opts.maxWaitMs ?? EGOV_MAX_WAIT_MS;

  const startedAt = Date.now();
  const serverRemainingMs = init.expires_at * 1000 - startedAt;
  const effectiveWaitMs =
    serverRemainingMs > 0 ? Math.min(serverRemainingMs + 5_000, maxWaitMs) : maxWaitMs;
  const deadlineMs = startedAt + effectiveWaitMs;
  let nextDelayMs = pollIntervalMs;
  let polledOnce = false;

  while (!polledOnce || Date.now() < deadlineMs) {
    if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    const remainingMs = deadlineMs - Date.now();
    if (polledOnce && remainingMs <= 0) break;

    const waitMs = polledOnce ? Math.min(nextDelayMs, Math.max(0, remainingMs)) : nextDelayMs;
    if (waitMs > 0) {
      await sleep(waitMs, opts.signal);
    }
    nextDelayMs = pollIntervalMs;
    if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    if (polledOnce && Date.now() >= deadlineMs) break;

    let statusResp: KzEgovQrStatusResponse;
    try {
      polledOnce = true;
      statusResp = await transport.egovQrStatus(init.session_id, { signal: opts.signal });
    } catch (err) {
      if (isAbortError(err)) throw err;
      const status = extractHttpStatus(err);
      if (status === 429) {
        nextDelayMs = extractRetryAfterMs(err) ?? pollIntervalMs;
        continue;
      }
      if (status === 400 || status === 401 || status === 404 || status === 410) {
        throw new KzEdsError('egov_expired');
      }
      throw err;
    }

    if (statusResp.status === 'verified') {
      opts.onExchanging?.();
      return transport.egovQrExchange(init.session_id, init.exchange_token, { signal: opts.signal });
    }
    if (statusResp.status === 'rejected') {
      throw new KzEdsError('egov_rejected');
    }
  }

  throw new KzEdsError('egov_expired');
}

export interface KzEdsClient<TAuth = KzPrincipal> {
  readonly transport: KzEdsTransport<TAuth>;
  loginWithNcaLayer(opts?: Omit<LoginWithNcaLayerOptions<TAuth>, 'transport'>): Promise<TAuth>;
  startEgovQrSession(opts?: Omit<StartEgovQrOptions<TAuth>, 'transport'>): Promise<EgovQrSession>;
  pollEgovQrUntilAuth(
    init: KzEgovQrInitResponse,
    opts?: Omit<PollEgovQrOptions<TAuth>, 'transport'>,
  ): Promise<TAuth>;
}

/** Create a reusable KZ EDS client bound to a configured `basePath` / `endpoints` or custom `transport`. */
export function createKzEdsClient<TAuth = KzPrincipal>(
  opts: KzEdsClientOptions & { transport?: KzEdsTransport<TAuth> } = {},
): KzEdsClient<TAuth> {
  const transport = opts.transport ?? createFetchKzEdsTransport<TAuth>(opts);
  return {
    transport,
    loginWithNcaLayer: (callOpts = {}) => loginWithNcaLayer<TAuth>({ ...callOpts, transport }),
    startEgovQrSession: (callOpts = {}) => startEgovQrSession<TAuth>({ ...callOpts, transport }),
    pollEgovQrUntilAuth: (init, callOpts = {}) => pollEgovQrUntilAuth<TAuth>(init, { ...callOpts, transport }),
  };
}
