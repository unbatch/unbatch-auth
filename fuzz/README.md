# `unbatch-auth` Fuzzing Harness

Fuzzing targets (`libfuzzer-sys`) covering the pure-Rust ASN.1 BER/DER & CMS/X.509 parser, XMLDSig anti-XSW validator, NCA RK Subject DN & IIN/BIN/timestamp parsers, and CEF/Syslog RFC 5424 log-injection escaping.

## Targets

| Target | Source | Coverage & Invariants |
|---|---|---|
| `cms_der` | [`fuzz_targets/cms_der.rs`](fuzz_targets/cms_der.rs) | BER→DER canonicalization (idempotence), `SignedData` + X.509 parsing, cross-parser agreement (`inspect_cms_signed_data` vs `canonicalize_and_parse_cms_signed_data`), `select_signer_cert` (non-CA & single-signer invariant), `classify_x509_ca_role`, Base64 CMS decode |
| `xmldsig` | [`fuzz_targets/xmldsig.rs`](fuzz_targets/xmldsig.rs) | XMLDSig anti-XSW structural validation (`validate_enveloped_xml_structure`) and `extract_x509_from_xml` (unique non-CA end-entity invariant) |
| `subject_dn_iin_bin` | [`fuzz_targets/subject_dn_iin_bin.rs`](fuzz_targets/subject_dn_iin_bin.rs) | `parse_nca_subject_dn` (conflicting-ID fail-closed invariant), mod-11 `is_valid_iin` / `is_valid_bin` / `compute_iin_bin_check_digit`, ASN.1 `UTCTime`/`GeneralizedTime` & civil-date conversion |
| `cef_escape` | [`fuzz_targets/cef_escape.rs`](fuzz_targets/cef_escape.rs) | `escape_cef_header`, `escape_cef_ext`, `CefFormatter::format_cef`, `format_syslog_rfc5424` (zero raw `\r`/`\n` injection invariant across all fields & masking policies) |

## Running `cargo fuzz` (Nightly Rust on Linux/macOS)

```sh
cargo install cargo-fuzz

# 60-second runs from the repository root
cargo +nightly fuzz run --fuzz-dir fuzz cms_der -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz xmldsig -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz subject_dn_iin_bin -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz cef_escape -- -max_total_time=60
```

## Documentation

[Threat Model](../docs/threat-model.md) · [Security Policy](../SECURITY.md)
