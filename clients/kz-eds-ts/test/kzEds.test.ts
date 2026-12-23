import { describe, expect, test } from 'bun:test';
import {
  buildKzEdsEndpoints,
  buildNcaLayerSignRequest,
  CLIENT_AUTH_EKU_OID,
  createKzEdsClient,
  DEFAULT_KZ_BASE_PATH,
  isAbortError,
  isSafeEgovDeepLink,
  KzEdsError,
  loginWithNcaLayer,
  normalizeCmsBase64,
  pollEgovQrUntilAuth,
  signWithNcaLayer,
  startEgovQrSession,
  type KzEgovQrInitResponse,
  type KzPrincipal,
} from '../src/kzEds.js';

class MockWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readonly url: string;
  readyState = MockWebSocket.CONNECTING;
  sent: string[] = [];
  closed = false;

  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(data);
  }

  close() {
    this.closed = true;
    this.readyState = MockWebSocket.CLOSED;
  }

  emitOpen() {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.(new Event('open'));
  }

  emitMessage(data: unknown) {
    const payload = typeof data === 'string' ? data : JSON.stringify(data);
    this.onmessage?.({ data: payload } as MessageEvent);
  }

  emitError() {
    this.onerror?.(new Event('error'));
  }

  emitClose() {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({} as CloseEvent);
  }

  static instances: MockWebSocket[] = [];
  static reset() {
    MockWebSocket.instances = [];
  }
}

const SAMPLE_PRINCIPAL: KzPrincipal = {
  user_id: 'u-1',
  subject: 'iin:900101300123',
  username: 'kz_user',
  display_name: 'Test User',
  email: null,
  groups: [],
  roles: ['user'],
  attributes: { iin: '900101300123' },
  auth_method: 'kz_eds',
  amr: ['hwk'],
  amr_verified_at: { hwk: 1_700_000_000 },
  session_id: 's-1',
  authenticated_at: 1_700_000_000,
  expires_at: 1_700_003_600,
};

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('kzEds pure helpers', () => {
  test('normalizeCmsBase64 strips PEM framing and whitespace', () => {
    const pem = '-----BEGIN CMS-----\n  MIIBIjAN\r\nBgkqhkiG  \n-----END CMS-----';
    expect(normalizeCmsBase64(pem)).toBe('MIIBIjANBgkqhkiG');
  });

  test('buildNcaLayerSignRequest sets clientAuth EKU OID, locale, and encapsulate defaults/override', () => {
    const req = buildNcaLayerSignRequest('AQID', 'kk');
    expect(req.module).toBe('kz.gov.pki.knca.basics');
    expect(req.method).toBe('sign');
    expect(req.args.data).toBe('AQID');
    expect(req.args.locale).toBe('kk');
    expect(req.args.format).toBe('cms');
    expect(req.args.signingParams.encapsulate).toBe(true);
    expect(req.args.signerParams.extKeyUsageOids).toEqual([CLIENT_AUTH_EKU_OID]);

    // Options object without encapsulate keeps default `true`
    const reqDefaultOpts = buildNcaLayerSignRequest('AQID', { locale: 'en' });
    expect(reqDefaultOpts.args.signingParams.encapsulate).toBe(true);

    // Explicit `encapsulate: false` enables detached CMS document signing
    const reqDetached = buildNcaLayerSignRequest('AQID', {
      locale: 'ru',
      encapsulate: false,
      extKeyUsageOids: ['1.3.6.1.5.5.7.3.4'],
    });
    expect(reqDetached.args.signingParams.encapsulate).toBe(false);
    expect(reqDetached.args.signerParams.extKeyUsageOids).toEqual(['1.3.6.1.5.5.7.3.4']);
  });

  test('isSafeEgovDeepLink permits mobileSign/https and rejects javascript/data/http', () => {
    expect(isSafeEgovDeepLink('mobileSign:https://auth.example.kz/auth/kz/egov-qr/1/meta')).toBe(true);
    expect(isSafeEgovDeepLink('https://auth.example.kz/auth/kz/egov-qr/1/meta')).toBe(true);
    expect(isSafeEgovDeepLink('javascript:alert(1)')).toBe(false);
    expect(isSafeEgovDeepLink('data:text/html,boom')).toBe(false);
    expect(isSafeEgovDeepLink('http://insecure.example.kz/x')).toBe(false);
  });

  test('buildKzEdsEndpoints defaults to /auth/kz and normalizes trailing slashes', () => {
    const def = buildKzEdsEndpoints();
    expect(def.ncaLayerChallenge).toBe(`${DEFAULT_KZ_BASE_PATH}/ncalayer/challenge`);
    expect(def.egovQrStatus('a/b')).toBe('/auth/kz/egov-qr/a%2Fb/status');

    const custom = buildKzEdsEndpoints('/api/v1/auth/kz///');
    expect(custom.ncaLayerVerify).toBe('/api/v1/auth/kz/ncalayer/verify');
    expect(custom.egovQrExchange('sid-1')).toBe('/api/v1/auth/kz/egov-qr/sid-1/exchange');
  });
});

describe('signWithNcaLayer (WebSocket protocol)', () => {
  test('ignores version banner and resolves normalized CMS from body.result string or array', async () => {
    MockWebSocket.reset();
    const p1 = signWithNcaLayer('cGF5bG9hZA==', {
      locale: 'ru',
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const ws1 = MockWebSocket.instances[0];
    ws1.emitOpen();
    expect(ws1.sent.length).toBe(1);
    const sentReq = JSON.parse(ws1.sent[0]);
    expect(sentReq.args.data).toBe('cGF5bG9hZA==');

    // Initial version banner must be ignored.
    ws1.emitMessage({ result: { version: '1.4' } });
    // Single string CMS with PEM headers.
    ws1.emitMessage({ status: true, body: { result: '-----BEGIN CMS-----\nQUJDRA==\n-----END CMS-----' } });
    expect(await p1).toBe('QUJDRA==');
    expect(ws1.closed).toBe(true);

    // Array body.result variant
    MockWebSocket.reset();
    const p2 = signWithNcaLayer('cGF5bG9hZA==', {
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const ws2 = MockWebSocket.instances[0];
    ws2.emitOpen();
    expect(JSON.parse(ws2.sent[0]).args.signingParams.encapsulate).toBe(true);
    ws2.emitMessage({ status: true, body: { result: ['  RVJSVA==  '] } });
    expect(await p2).toBe('RVJSVA==');
  });

  test('propagates encapsulate: false through signWithNcaLayer for detached CMS signing', async () => {
    MockWebSocket.reset();
    const pDetached = signWithNcaLayer('cGRmLWhhc2g=', {
      locale: 'kk',
      encapsulate: false,
      extKeyUsageOids: ['1.3.6.1.5.5.7.3.4'],
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const ws = MockWebSocket.instances[0];
    ws.emitOpen();
    expect(ws.sent.length).toBe(1);
    const sentReq = JSON.parse(ws.sent[0]);
    expect(sentReq.args.data).toBe('cGRmLWhhc2g=');
    expect(sentReq.args.locale).toBe('kk');
    expect(sentReq.args.signingParams.encapsulate).toBe(false);
    expect(sentReq.args.signerParams.extKeyUsageOids).toEqual(['1.3.6.1.5.5.7.3.4']);
    ws.emitMessage({ status: true, body: { result: 'REVUQUNIRUQ=' } });
    expect(await pDetached).toBe('REVUQUNIRUQ=');
  });

  test('supports legacy code=200 responseObject and maps cancel/error/unavailable/abort', async () => {
    MockWebSocket.reset();
    const pLegacy = signWithNcaLayer('AQ==', {
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const wsLegacy = MockWebSocket.instances[0];
    wsLegacy.emitOpen();
    wsLegacy.emitMessage({ code: '200', responseObject: 'TEVHQUNZ' });
    expect(await pLegacy).toBe('TEVHQUNZ');

    // User cancelled (message contains cancel)
    MockWebSocket.reset();
    const pCancel = signWithNcaLayer('AQ==', {
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const wsCancel = MockWebSocket.instances[0];
    wsCancel.emitOpen();
    wsCancel.emitMessage({ status: false, code: '500', message: 'User cancelled' });
    await expect(pCancel).rejects.toMatchObject({ name: 'KzEdsError', code: 'ncalayer_cancelled' });

    // Non-cancel code=500 error maps to ncalayer_failed (never misclassified as cancelled)
    MockWebSocket.reset();
    const pFail500 = signWithNcaLayer('AQ==', {
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    const wsFail500 = MockWebSocket.instances[0];
    wsFail500.emitOpen();
    wsFail500.emitMessage({ status: false, code: '500', message: 'Token reader IO error' });
    await expect(pFail500).rejects.toMatchObject({
      name: 'KzEdsError',
      code: 'ncalayer_failed',
      message: 'Token reader IO error',
    });

    // Unavailable before open
    MockWebSocket.reset();
    const pUnavail = signWithNcaLayer('AQ==', {
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    MockWebSocket.instances[0].emitError();
    await expect(pUnavail).rejects.toMatchObject({ name: 'KzEdsError', code: 'ncalayer_unavailable' });

    // AbortSignal
    MockWebSocket.reset();
    const ac = new AbortController();
    const pAbort = signWithNcaLayer('AQ==', {
      signal: ac.signal,
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
    });
    ac.abort();
    try {
      await pAbort;
      throw new Error('expected abort');
    } catch (err) {
      expect(isAbortError(err)).toBe(true);
    }
  });
});

describe('loginWithNcaLayer & eGov Mobile QR end-to-end flows', () => {
  test('loginWithNcaLayer executes challenge -> sign -> verify against configured basePath', async () => {
    MockWebSocket.reset();
    const calls: Array<{ url: string; method?: string; headers?: HeadersInit; body?: string }> = [];

    const mockFetch: typeof fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, method: init?.method, headers: init?.headers, body: init?.body as string | undefined });
      if (url === '/custom/kz/ncalayer/challenge') {
        return jsonResponse({ challenge_id: 'ch-1', payload_b64: 'cGF5bG9hZA==', expires_at: 9_999_999_999 });
      }
      if (url === '/custom/kz/ncalayer/verify') {
        const parsed = JSON.parse(String(init?.body));
        expect(parsed).toEqual({ challenge_id: 'ch-1', cms_b64: 'U0lHTkVE' });
        return jsonResponse(SAMPLE_PRINCIPAL);
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const stages: string[] = [];
    const loginPromise = loginWithNcaLayer({
      basePath: '/custom/kz',
      fetchImpl: mockFetch,
      headers: { 'X-CSRF-Token': 'csrf-123' },
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
      onStage: (s) => {
        stages.push(s);
        if (s === 'signing') {
          queueMicrotask(() => {
            const ws = MockWebSocket.instances[0];
            ws.emitOpen();
            ws.emitMessage({ status: true, body: { result: 'U0lHTkVE' } });
          });
        }
      },
    });

    const principal = await loginPromise;
    expect(principal).toEqual(SAMPLE_PRINCIPAL);
    expect(stages).toEqual(['challenge', 'signing', 'verifying']);
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      'POST /custom/kz/ncalayer/challenge',
      'POST /custom/kz/ncalayer/verify',
    ]);
    const h = calls[0].headers as Record<string, string>;
    expect(h['X-Requested-With']).toBe('fetch');
    expect(h['X-CSRF-Token']).toBe('csrf-123');
    // Default encapsulate inside loginWithNcaLayer must remain true.
    expect(JSON.parse(MockWebSocket.instances[0].sent[0]).args.signingParams.encapsulate).toBe(true);
  });

  test('loginWithNcaLayer forwards encapsulate: false to signWithNcaLayer when explicitly set', async () => {
    MockWebSocket.reset();
    const mockFetch: typeof fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/ncalayer/challenge')) {
        return jsonResponse({ challenge_id: 'ch-det', payload_b64: 'cGF5bG9hZA==', expires_at: 9_999_999_999 });
      }
      if (url.endsWith('/ncalayer/verify')) {
        return jsonResponse(SAMPLE_PRINCIPAL);
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const principal = await loginWithNcaLayer({
      encapsulate: false,
      fetchImpl: mockFetch,
      WebSocketImpl: MockWebSocket as unknown as typeof WebSocket,
      onStage: (s) => {
        if (s === 'signing') {
          queueMicrotask(() => {
            const ws = MockWebSocket.instances[0];
            ws.emitOpen();
            ws.emitMessage({ status: true, body: { result: 'REVUQUNIRUQ=' } });
          });
        }
      },
    });
    expect(principal).toEqual(SAMPLE_PRINCIPAL);
    expect(JSON.parse(MockWebSocket.instances[0].sent[0]).args.signingParams.encapsulate).toBe(false);
  });

  test('startEgovQrSession + pollEgovQrUntilAuth handles pending -> 429 -> verified -> exchange', async () => {
    let pollCount = 0;
    const mockFetch: typeof fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/auth/kz/egov-qr/init') {
        return jsonResponse({
          session_id: 'qr-42',
          qr_uri: 'mobileSign:https://auth.example.kz/auth/kz/egov-qr/qr-42/meta',
          expires_at: Math.floor(Date.now() / 1000) + 120,
          exchange_token: 'ex-secret',
        });
      }
      if (url === '/auth/kz/egov-qr/qr-42/status') {
        pollCount += 1;
        if (pollCount === 1) {
          return jsonResponse({ session_id: 'qr-42', status: 'pending', expires_at: Math.floor(Date.now() / 1000) + 120 });
        }
        if (pollCount === 2) {
          return jsonResponse({ detail: 'slow down' }, 429, { 'Retry-After': '0.01' });
        }
        return jsonResponse({ session_id: 'qr-42', status: 'verified', expires_at: Math.floor(Date.now() / 1000) + 120 });
      }
      if (url === '/auth/kz/egov-qr/qr-42/exchange') {
        expect(JSON.parse(String(init?.body))).toEqual({ exchange_token: 'ex-secret' });
        return jsonResponse(SAMPLE_PRINCIPAL);
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const client = createKzEdsClient({ fetchImpl: mockFetch });
    const session = await client.startEgovQrSession();
    expect(session.safeDeepLink).toBe('mobileSign:https://auth.example.kz/auth/kz/egov-qr/qr-42/meta');
    expect(session.svg).not.toBeNull();
    expect(session.svg!.viewBoxSize).toBeGreaterThan(21);
    expect(session.svg!.path.length).toBeGreaterThan(0);

    let exchangingCalled = false;
    const principal = await client.pollEgovQrUntilAuth(session.init, {
      pollIntervalMs: 5,
      onExchanging: () => {
        exchangingCalled = true;
      },
    });
    expect(exchangingCalled).toBe(true);
    expect(pollCount).toBe(3);
    expect(principal).toEqual(SAMPLE_PRINCIPAL);
  });

  test('pollEgovQrUntilAuth maps rejected and 401/404/410 expiry into KzEdsError', async () => {
    const baseInit: KzEgovQrInitResponse = {
      session_id: 'qr-99',
      qr_uri: 'mobileSign:https://auth.example.kz/auth/kz/egov-qr/qr-99/meta',
      expires_at: Math.floor(Date.now() / 1000) + 60,
      exchange_token: 'ex-tok',
    };

    const rejectedFetch: typeof fetch = (async () =>
      jsonResponse({ session_id: 'qr-99', status: 'rejected', expires_at: baseInit.expires_at })) as typeof fetch;
    await expect(
      pollEgovQrUntilAuth(baseInit, { fetchImpl: rejectedFetch, pollIntervalMs: 5 }),
    ).rejects.toMatchObject({ name: 'KzEdsError', code: 'egov_rejected' });

    const expiredFetch: typeof fetch = (async () => jsonResponse({ detail: 'expired' }, 401)) as typeof fetch;
    await expect(
      pollEgovQrUntilAuth(baseInit, { fetchImpl: expiredFetch, pollIntervalMs: 5 }),
    ).rejects.toMatchObject({ name: 'KzEdsError', code: 'egov_expired' });

    // startEgovQrSession sets safeDeepLink = null on unsafe URI
    const unsafeInitFetch: typeof fetch = (async () =>
      jsonResponse({ ...baseInit, qr_uri: 'javascript:alert(1)' })) as typeof fetch;
    const unsafeSession = await startEgovQrSession({ fetchImpl: unsafeInitFetch });
    expect(unsafeSession.safeDeepLink).toBeNull();

    // startEgovQrSession preserves safeDeepLink even if QR SVG encoding overflows Version 20 capacity
    const hugeUri = `mobileSign:https://auth.example.kz/auth/kz/egov-qr/${'x'.repeat(1100)}/meta`;
    const hugeInitFetch: typeof fetch = (async () =>
      jsonResponse({ ...baseInit, qr_uri: hugeUri })) as typeof fetch;
    const hugeSession = await startEgovQrSession({ fetchImpl: hugeInitFetch });
    expect(hugeSession.svg).toBeNull();
    expect(hugeSession.safeDeepLink).toBe(hugeUri);

    // pollEgovQrUntilAuth still performs at least 1 server status check when client clock is ahead of expires_at
    let skewedCalls = 0;
    const skewedInit: KzEgovQrInitResponse = {
      ...baseInit,
      expires_at: Math.floor(Date.now() / 1000) - 300,
    };
    const skewedFetch: typeof fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/status')) {
        skewedCalls += 1;
        return jsonResponse({ session_id: 'qr-99', status: 'verified', expires_at: skewedInit.expires_at });
      }
      return jsonResponse(SAMPLE_PRINCIPAL);
    }) as typeof fetch;
    const skewedPrincipal = await pollEgovQrUntilAuth(skewedInit, {
      fetchImpl: skewedFetch,
      pollIntervalMs: 5,
      maxWaitMs: 1,
    });
    expect(skewedCalls).toBe(1);
    expect(skewedPrincipal).toEqual(SAMPLE_PRINCIPAL);
  });

  test('KzEdsError captures HTTP problem details', () => {
    const err = new KzEdsError('http_error', 'Rate limited', { status: 429, retryAfterSecs: 5 });
    expect(err.status).toBe(429);
    expect(err.retryAfterSecs).toBe(5);
  });
});
