#![no_main]

use libfuzzer_sys::fuzz_target;
use unbatch_auth::__kz_parse::{extract_x509_from_xml, parse_x509_certificate, validate_enveloped_xml_structure};

fuzz_target!(|data: &[u8]| {
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };

    let _ = validate_enveloped_xml_structure(xml);

    if let Some(cert_der) = extract_x509_from_xml(xml) {
        let parsed = parse_x509_certificate(&cert_der).expect("extracted XML X.509 DER must parse cleanly");
        assert!(!parsed.is_ca, "extract_x509_from_xml must never return a CA certificate");
    }
});
