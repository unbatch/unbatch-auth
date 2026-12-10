## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of change

- [ ] Bug fix
- [ ] Security hardening
- [ ] New feature
- [ ] Documentation / examples
- [ ] CI / packaging / refactor

## Checklist

- [ ] `cargo fmt --all -- --check` (and `cargo fmt --manifest-path fuzz/Cargo.toml -- --check` if `fuzz/` touched)
- [ ] `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --locked --workspace --all-features` and `cargo test --locked --workspace --doc --all-features`
- [ ] `cargo deny check` passes (zero copyleft, zero unpatched advisories)
- [ ] Core remains `#![forbid(unsafe_code)]`, product-agnostic, and free of hardcoded regional columns
- [ ] Added or updated tests covering the behavior change
- [ ] Updated relevant docs and `CHANGELOG.md` (if user-facing)
