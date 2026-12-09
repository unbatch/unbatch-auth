# Security Policy

## Security Guarantees

`unbatch-auth` is designed for high-assurance enterprise and on-premises environments:

1. **`#![forbid(unsafe_code)]`** across the entire `unbatch-auth` crate. The sole `unsafe` FFI boundary is isolated in the separate `unbatch-kalkan-worker` binary process.
2. **No secret leaks in logs or `Debug`:** `SecretString`, `MasterKey`, `UserRecord`, `SessionRecord`, `IssuedSession`, `TotpEnrollment`, `OidcProviderConfig`, `LdapConfig`, and `OpenNcaLayerConfig` redact sensitive material in `Debug` output and zeroize key material on drop.
3. **Opaque hash-only sessions:** Clients receive 256-bit CSPRNG opaque tokens; `SessionStore` persists only `SHA-256(token)`.
4. **Non-enumerating authentication errors:** External RFC 7807 `ProblemDetails` responses never distinguish between unknown user, wrong password, disabled account, or locked account; exact reasons are written strictly to `AuditEvent`.
5. **Single-use atomic challenges:** OIDC `state`/PKCE, MFA challenges, NCALayer challenges, and eGov Mobile QR exchanges use atomic `consume_challenge_once` (`DELETE ... RETURNING` in PostgreSQL).
6. **Zero-copyleft & zero known advisories:** Continuously enforced with `cargo deny check`.

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- Contact: `security@unbatch.dev` (or GitHub Private Vulnerability Reporting).
- Include reproduction steps, affected Cargo features, and potential impact.
- We aim to acknowledge reports within 48 hours.
