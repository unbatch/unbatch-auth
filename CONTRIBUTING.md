# Contributing to `unbatch-auth`

Thank you for your interest in contributing!

## Development Requirements

- Rust `1.100+` (`edition = "2024"`, `resolver = "3"`)
- `cargo-deny` (`cargo install cargo-deny`)

## Before Opening a Pull Request

Run the full verification suite locally (all tests run 100% offline):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p unbatch-auth --no-default-features --all-targets -- -D warnings
cargo test --workspace --all-features
cargo test -p unbatch-auth --no-default-features --features "local,cef,axum"
cargo deny check
```

## Architectural Rules

1. Keep `crates/unbatch-auth` 100% `#![forbid(unsafe_code)]`.
2. Keep the core domain types (`Principal`, `UserRecord`, `AuditEvent`, `migrations/0001_init_auth.sql`) product- and country-agnostic. Do not hardcode product-specific or country-specific fields (such as `iin`/`bin`) into core types.
3. Never weaken existing security tests. Add negative security tests for every new authentication flow.
4. All dependencies must use permissive licenses allowed in `deny.toml`.

## CI Runners

CI runs on GitHub-hosted runners (`ubuntu-latest`, `macos-latest`, `windows-latest`) via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
