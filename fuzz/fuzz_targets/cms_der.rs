#![no_main]

use libfuzzer_sys::fuzz_target;
use unbatch_auth::__kz_parse::{
    ber_to_der, canonicalize_and_parse_cms_signed_data, classify_x509_ca_role, decode_cms_base64,
    inspect_cms_signed_data, parse_x509_certificate, select_signer_cert,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(canonical) = ber_to_der(data) {
        // Canonicalization must be strictly idempotent.
        let second = ber_to_der(&canonical).expect("canonical DER must re-canonicalize cleanly");
        assert_eq!(canonical, second);
        let _ = inspect_cms_signed_data(&canonical);
    }

    if let Ok((_canonical, parsed)) = canonicalize_and_parse_cms_signed_data(data) {
        if let Some(cert) = select_signer_cert(&parsed.certificates, &parsed.signer_infos) {
            assert!(!cert.is_ca, "select_signer_cert must never return a CA certificate");
            assert_eq!(parsed.signer_infos.len(), 1, "select_signer_cert must require exactly one SignerInfo");
        }
    }

    let _ = parse_x509_certificate(data);
    let _ = classify_x509_ca_role(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = decode_cms_base64(text);
    }
});
