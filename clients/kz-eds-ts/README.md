# `@unbatch/kz-eds`

Zero-dependency TypeScript browser client for Kazakhstan NCA EDS authentication powered by [`unbatch-auth`](../../README.md) (`feature = "kz"`):

- **Desktop NCALayer / OpenNCALayer** (`wss://127.0.0.1:13579/`, `kz.gov.pki.knca.basics` CMS signing filtered to `id-kp-clientAuth` `1.3.6.1.5.5.7.3.2`)
- **eGov Mobile QR** (`mobileSign:...` QR flow with status polling, `Retry-After` backoff, clock-skew-safe deadline, `AbortSignal`, and browser-bound `exchange_token`)
- **Offline ISO/IEC 18004 SVG QR Encoder** (Byte mode, Versions 1–20, ECC M with L fallback) for air-gapped deployments without third-party QR dependencies

## Quick Start (Default `unbatch-auth` `/auth/kz` Mount)

```ts
import {
  createKzEdsClient,
  qrToSvgString,
  KzEdsError,
  isAbortError,
} from '@unbatch/kz-eds';

// Defaults to basePath = "/auth/kz", credentials = "include", X-Requested-With: "fetch"
const kz = createKzEdsClient();

// 1. Desktop NCALayer / OpenNCALayer login
const principal = await kz.loginWithNcaLayer({
  locale: 'ru',
  onStage: (stage) => console.log('Stage:', stage),
});

// 2. eGov Mobile QR login
const controller = new AbortController();
const qrSession = await kz.startEgovQrSession({ signal: controller.signal });
// Render offline SVG using qrSession.svg ({ viewBoxSize, path }) or qrToSvgString(qrSession.init.qr_uri)
// Optionally show mobile deep link when qrSession.safeDeepLink !== null
const qrPrincipal = await kz.pollEgovQrUntilAuth(qrSession.init, {
  signal: controller.signal,
  onExchanging: () => console.log('Exchanging token...'),
});
```

## Custom Base Path or Custom HTTP Transport

Products mounting `unbatch-auth` under a versioned prefix (e.g. `/api/v1/auth/kz`) or using double-submit CSRF headers can customize `basePath`, `headers`, or plug in a custom `transport`:

```ts
const kz = createKzEdsClient<MyAuthResponse>({
  basePath: '/api/v1/auth/kz',
  headers: () => ({
    'X-Requested-With': 'fetch',
    'X-CSRF-Token': readCsrfCookie(),
  }),
});
```

## Testing

```bash
bun test
```

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
