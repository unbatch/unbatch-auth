#![no_main]

use libfuzzer_sys::fuzz_target;
use unbatch_auth::__kz_parse::{
    TAG_GENERALIZED_TIME, TAG_UTC_TIME, civil_to_unix_secs, compute_iin_bin_check_digit, is_valid_bin, is_valid_iin,
    parse_asn1_time, parse_nca_subject_dn, validate_iin_bin,
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_asn1_time(TAG_UTC_TIME, data);
    let _ = parse_asn1_time(TAG_GENERALIZED_TIME, data);

    if data.len() >= 10 {
        let year = i64::from(i16::from_le_bytes([data[0], data[1]]));
        let month = u32::from(data[2]);
        let day = u32::from(data[3]);
        let hour = i64::from(data[4]);
        let min = i64::from(data[5]);
        let sec = i64::from(data[6]);
        let _ = civil_to_unix_secs(year, month, day, hour, min, sec);
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let dn = parse_nca_subject_dn(text);
    if dn.has_conflicting_id {
        assert!(dn.iin.is_none() && dn.bin.is_none(), "conflicting IIN/BIN must fail closed");
    }
    let _ = dn.full_name();

    let valid_mod11 = validate_iin_bin(text);
    if is_valid_iin(text) {
        assert!(valid_mod11 && text != "000000000000");
    }
    if is_valid_bin(text) {
        assert!(valid_mod11 && text != "000000000000");
    }
    if let Some(check) = compute_iin_bin_check_digit(text) {
        let candidate = format!("{text}{check}");
        assert!(validate_iin_bin(&candidate), "computed check digit must satisfy mod-11 validator");
    }
});
