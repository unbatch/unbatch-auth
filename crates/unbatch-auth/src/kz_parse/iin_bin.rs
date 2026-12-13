/// Validates a 12-digit Kazakhstan IIN (Individual Identification Number) or
/// BIN (Business Identification Number) using the official two-pass modulo-11 checksum.
///
/// Pass 1 weights: `[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]`
/// Pass 2 weights (only if pass 1 remainder == 10): `[3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]`
/// If pass 2 remainder == 10, the number is invalid.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "kz")]
/// # fn main() -> Result<(), &'static str> {
/// use unbatch_auth::providers::kz::iin_bin::{compute_iin_bin_check_digit, is_valid_iin};
///
/// let check = compute_iin_bin_check_digit("90010130012").ok_or("invalid prefix")?;
/// let iin = format!("90010130012{check}");
/// assert!(is_valid_iin(&iin));
/// assert!(!is_valid_iin("000000000000"));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "kz"))]
/// # fn main() {}
/// ```
#[must_use]
pub fn validate_iin_bin(value: &str) -> bool {
    const W1: [u32; 11] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const W2: [u32; 11] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];

    let bytes = value.as_bytes();
    if bytes.len() != 12 || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let digits: [u32; 12] = std::array::from_fn(|i| u32::from(bytes[i] - b'0'));

    let sum1: u32 = W1.iter().zip(&digits[..11]).map(|(w, d)| w * d).sum();
    let rem1 = sum1 % 11;
    let check = if rem1 == 10 {
        let sum2: u32 = W2.iter().zip(&digits[..11]).map(|(w, d)| w * d).sum();
        let rem2 = sum2 % 11;
        if rem2 == 10 {
            return false;
        }
        rem2
    } else {
        rem1
    };

    check == digits[11]
}

/// Validates a Kazakhstan IIN (12 digits, valid mod-11 checksum, non-zero).
///
/// Accepts foreign citizen IINs (7th digit `0`) and post-2013 valid mod-11 IINs while rejecting
/// all-zero `"000000000000"` and checksum failures.
#[must_use]
pub fn is_valid_iin(value: &str) -> bool {
    value != "000000000000" && validate_iin_bin(value)
}

/// Validates a Kazakhstan BIN (12 digits, valid mod-11 checksum, registration month 01..=12,
/// entity type digit 4..=6).
#[must_use]
pub fn is_valid_bin(value: &str) -> bool {
    if value == "000000000000" || !validate_iin_bin(value) {
        return false;
    }
    let b = value.as_bytes();
    let month = (b[2] - b'0') * 10 + (b[3] - b'0');
    let entity_type = b[4] - b'0';
    (1..=12).contains(&month) && (4..=6).contains(&entity_type)
}

/// Computes the 12th check digit for an 11-digit IIN/BIN prefix (returns `None` if pass-2 remainder is 10).
#[must_use]
pub fn compute_iin_bin_check_digit(prefix11: &str) -> Option<u8> {
    const W1: [u32; 11] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const W2: [u32; 11] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];

    let bytes = prefix11.as_bytes();
    if bytes.len() != 11 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let digits: [u32; 11] = std::array::from_fn(|i| u32::from(bytes[i] - b'0'));

    let rem1 = W1.iter().zip(&digits).map(|(w, d)| w * d).sum::<u32>() % 11;
    let check = if rem1 == 10 {
        let rem2 = W2.iter().zip(&digits).map(|(w, d)| w * d).sum::<u32>() % 11;
        if rem2 == 10 {
            return None;
        }
        rem2
    } else {
        rem1
    };
    u8::try_from(check).ok()
}

/// Parsed fields from an X.500 Subject Distinguished Name issued by NCA RK (НУЦ РК).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NcaSubjectDn {
    pub iin: Option<String>,
    pub bin: Option<String>,
    pub common_name: Option<String>,
    pub surname: Option<String>,
    pub given_name: Option<String>,
    pub organization: Option<String>,
    pub country: Option<String>,
    pub email: Option<String>,
    /// Set to `true` when conflicting duplicate `IIN` or `BIN` RDNs were encountered (fail closed).
    pub has_conflicting_id: bool,
}

impl NcaSubjectDn {
    /// Builds a best-effort full name from `CN` and `G` (patronymic / given name in NCA RK certs).
    #[must_use]
    pub fn full_name(&self) -> String {
        match (&self.common_name, &self.given_name) {
            (Some(cn), Some(g)) if !cn.contains(g) => format!("{cn} {g}"),
            (Some(cn), _) => cn.clone(),
            (None, Some(g)) => g.clone(),
            (None, None) => String::new(),
        }
    }
}

/// Parses an NCA RK certificate Subject DN string (comma- or slash-separated, RFC 4514 quoting/escaping).
///
/// Recognizes standard NCA RK attributes:
/// - `SERIALNUMBER=IINxxxxxxxxxxxx` -> `iin`
/// - `OU=BINxxxxxxxxxxxx` -> `bin`
/// - `CN=...` -> `common_name`
/// - `SURNAME=...` / `SN=...` -> `surname`
/// - `G=...` / `GIVENNAME=...` -> `given_name`
/// - `O=...` -> `organization`
/// - `C=...` -> `country`
/// - `E=...` / `EMAILADDRESS=...` -> `email`
#[must_use]
pub fn parse_nca_subject_dn(dn: &str) -> NcaSubjectDn {
    let mut out = NcaSubjectDn::default();
    let trimmed = dn.trim();
    if trimmed.is_empty() {
        return out;
    }

    // Support both RFC 4514 comma-separated DNs and OpenSSL `/CN=.../SERIALNUMBER=...` DNs.
    // RFC 4514 DNs never start with `/`, whereas OpenSSL slash DNs may contain commas or
    // unpaired quotes inside `O=`, so quote-tracking is enabled ONLY for RFC 4514 comma DNs.
    let is_slash = trimmed.starts_with('/');
    let sep = if is_slash { '/' } else { ',' };
    let mut iin_conflict = false;
    let mut bin_conflict = false;

    for rdn in split_dn_rdns(trimmed, sep, !is_slash) {
        let rdn = rdn.trim();
        if rdn.is_empty() {
            continue;
        }
        // Handle multi-valued RDNs separated by unescaped '+'
        for ava in split_dn_rdns(rdn, '+', !is_slash) {
            let Some((raw_key, raw_val)) = ava.split_once('=') else {
                continue;
            };
            let key = raw_key.trim().to_ascii_uppercase();
            let val = unescape_dn_value(raw_val.trim());
            let val = val.trim().to_owned();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "SERIALNUMBER" | "2.5.4.5" => {
                    if let Some(stripped) = val.strip_prefix("IIN").or_else(|| val.strip_prefix("iin")) {
                        let candidate = stripped.trim().to_owned();
                        if !candidate.is_empty() {
                            match &out.iin {
                                Some(prev) if prev != &candidate => {
                                    iin_conflict = true;
                                }
                                None if !iin_conflict => {
                                    out.iin = Some(candidate);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                "OU" | "2.5.4.11" => {
                    if let Some(stripped) = val.strip_prefix("BIN").or_else(|| val.strip_prefix("bin")) {
                        let candidate = stripped.trim().to_owned();
                        if !candidate.is_empty() {
                            match &out.bin {
                                Some(prev) if prev != &candidate => {
                                    bin_conflict = true;
                                }
                                None if !bin_conflict => {
                                    out.bin = Some(candidate);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                "CN" | "2.5.4.3" => out.common_name = Some(val),
                "SURNAME" | "SN" | "2.5.4.4" => out.surname = Some(val),
                "G" | "GIVENNAME" | "2.5.4.42" => out.given_name = Some(val),
                "O" | "2.5.4.10" => out.organization = Some(val),
                "C" | "2.5.4.6" => out.country = Some(val),
                "E" | "EMAILADDRESS" | "1.2.840.113549.1.9.1" => out.email = Some(val),
                _ => {}
            }
        }
    }
    if iin_conflict || bin_conflict {
        out.has_conflicting_id = true;
        out.iin = None;
        out.bin = None;
    }
    out
}

fn split_dn_rdns(input: &str, sep: char, track_quotes: bool) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' if track_quotes => in_quotes = !in_quotes,
            c if c == sep && !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + sep.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Unescapes an RFC 4514 DN attribute value, including multi-byte UTF-8 `\XX` hex sequences.
pub(crate) fn unescape_dn_value(raw: &str) -> String {
    let s = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') { &raw[1..raw.len() - 1] } else { raw };
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut hex_buf: Vec<u8> = Vec::new();
    let mut i = 0usize;

    let flush_hex = |hex_buf: &mut Vec<u8>, out: &mut String| {
        if !hex_buf.is_empty() {
            out.push_str(&String::from_utf8_lossy(hex_buf));
            hex_buf.clear();
        }
    };

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                hex_buf.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            flush_hex(&mut hex_buf, &mut out);
            i += 1;
            if i < bytes.len() {
                let Some(ch) = s[i..].chars().next() else {
                    break;
                };
                out.push(ch);
                i += ch.len_utf8();
            }
        } else {
            flush_hex(&mut hex_buf, &mut out);
            let Some(ch) = s[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    flush_hex(&mut hex_buf, &mut out);
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    fn make_valid_number(prefix11: &str) -> String {
        let check = compute_iin_bin_check_digit(prefix11).expect("prefix should have valid check digit");
        format!("{prefix11}{check}")
    }

    #[test]
    fn validates_iin_and_bin_mod11_pass1_and_pass2() {
        // Valid IIN (pass 1)
        let iin = make_valid_number("90010130012");
        assert!(validate_iin_bin(&iin));
        assert!(is_valid_iin(&iin));

        // Flip last digit -> invalid checksum
        let mut bad = iin.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == '0' { '1' } else { '0' });
        assert!(!validate_iin_bin(&bad));
        assert!(!is_valid_iin(&bad));

        // Valid BIN (entity type digit = 4 at index 4)
        let bin = make_valid_number("24054000123");
        assert!(validate_iin_bin(&bin));
        assert!(is_valid_bin(&bin));

        // Wrong lengths & non-digits rejected
        assert!(!validate_iin_bin("12345678901"));
        assert!(!validate_iin_bin("1234567890123"));
        assert!(!validate_iin_bin("90010130012A"));

        // Find a prefix that exercises pass-2 (rem1 == 10) and verify both valid and invalid pass-2
        let mut found_pass2 = false;
        let mut found_double_10 = false;
        for n in 0..10_000u32 {
            let prefix = format!("9001013{n:04}");
            let digits: Vec<u32> = prefix.bytes().map(|b| u32::from(b - b'0')).collect();
            let r1 = (1..=11u32).zip(&digits).map(|(w, d)| w * d).sum::<u32>() % 11;
            if r1 == 10 {
                let w2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];
                let r2 = w2.iter().zip(&digits).map(|(w, d)| w * d).sum::<u32>() % 11;
                if r2 < 10 {
                    let full = format!("{prefix}{r2}");
                    assert!(validate_iin_bin(&full));
                    found_pass2 = true;
                } else {
                    assert!(compute_iin_bin_check_digit(&prefix).is_none());
                    for d in 0..=9 {
                        assert!(!validate_iin_bin(&format!("{prefix}{d}")));
                    }
                    found_double_10 = true;
                }
            }
            if found_pass2 && found_double_10 {
                break;
            }
        }
        assert!(found_pass2, "should test pass-2 mod-11 branch");
        assert!(found_double_10, "should test double-remainder-10 rejection");
    }

    #[test]
    fn parses_nca_subject_dn_comma_and_slash_formats() {
        let dn = r#"CN=ИВАНОВ ИВАН,SURNAME=ИВАНОВ,SERIALNUMBER=IIN900101300123,C=KZ,O="ТОО \"РОМАШКА\", БЦ",OU=BIN240540001234,G=ИВАНОВИЧ"#;
        let parsed = parse_nca_subject_dn(dn);
        assert_eq!(parsed.iin.as_deref(), Some("900101300123"));
        assert_eq!(parsed.bin.as_deref(), Some("240540001234"));
        assert_eq!(parsed.common_name.as_deref(), Some("ИВАНОВ ИВАН"));
        assert_eq!(parsed.given_name.as_deref(), Some("ИВАНОВИЧ"));
        assert_eq!(parsed.organization.as_deref(), Some(r#"ТОО "РОМАШКА", БЦ"#));
        assert_eq!(parsed.country.as_deref(), Some("KZ"));
        assert_eq!(parsed.full_name(), "ИВАНОВ ИВАН ИВАНОВИЧ");

        let slash_dn = "/C=KZ/CN=TEST USER/SERIALNUMBER=IIN900101300123/G=TEST/OU=BIN240540001234";
        let parsed2 = parse_nca_subject_dn(slash_dn);
        assert_eq!(parsed2.iin.as_deref(), Some("900101300123"));
        assert_eq!(parsed2.bin.as_deref(), Some("240540001234"));
        assert_eq!(parsed2.country.as_deref(), Some("KZ"));

        // OpenSSL slash-separated DN containing commas inside O= must still parse using `/`.
        let slash_with_comma =
            r#"/C=KZ/O=ТОО "РОМАШКА", БЦ/CN=TEST USER/SERIALNUMBER=IIN900101300123/OU=BIN240540001234"#;
        let parsed3 = parse_nca_subject_dn(slash_with_comma);
        assert_eq!(parsed3.iin.as_deref(), Some("900101300123"));
        assert_eq!(parsed3.bin.as_deref(), Some("240540001234"));
        assert_eq!(parsed3.organization.as_deref(), Some(r#"ТОО "РОМАШКА", БЦ"#));

        // OpenSSL slash DN with an unpaired quote inside O= must not swallow subsequent RDNs.
        let slash_unpaired = r#"/C=KZ/O=15" Monitor/SERIALNUMBER=IIN900101300123/OU=BIN240540001234"#;
        let parsed4 = parse_nca_subject_dn(slash_unpaired);
        assert_eq!(parsed4.iin.as_deref(), Some("900101300123"));
        assert_eq!(parsed4.bin.as_deref(), Some("240540001234"));
        assert_eq!(parsed4.organization.as_deref(), Some(r#"15" Monitor"#));

        // RFC 4514 \XX UTF-8 hex escapes (Cyrillic "ИВАН" = D0 98 D0 92 D0 90 D0 9D)
        let hex_dn = r"CN=\D0\98\D0\92\D0\90\D0\9D,SERIALNUMBER=IIN900101300123";
        let parsed5 = parse_nca_subject_dn(hex_dn);
        assert_eq!(parsed5.common_name.as_deref(), Some("ИВАН"));
        assert_eq!(parsed5.iin.as_deref(), Some("900101300123"));

        // Conflicting duplicate IIN or BIN RDNs MUST fail closed.
        let dup_iin = "SERIALNUMBER=IIN900101300123,SERIALNUMBER=IIN910515400231";
        let parsed_dup_iin = parse_nca_subject_dn(dup_iin);
        assert!(parsed_dup_iin.has_conflicting_id);
        assert!(parsed_dup_iin.iin.is_none());

        let conflicting_bin = "SERIALNUMBER=IIN900101300123,OU=BIN240540001234,OU=BIN210140009991";
        let parsed_dup_bin = parse_nca_subject_dn(conflicting_bin);
        assert!(parsed_dup_bin.has_conflicting_id);
        assert!(parsed_dup_bin.iin.is_none());
        assert!(parsed_dup_bin.bin.is_none());
    }

    #[test]
    fn iin_allows_foreigner_digit7_zero_and_rejects_all_zeros() {
        // Foreign citizen IIN with 7th digit == 0
        let foreigner_iin = make_valid_number("90010100012");
        assert!(is_valid_iin(&foreigner_iin));
        // Post-2013 valid mod-11 IIN with non-standard digit 7
        let post2013_iin = make_valid_number("95071280045");
        assert!(is_valid_iin(&post2013_iin));
        // All-zero IIN must be rejected even though 0 mod 11 == 0
        assert!(!is_valid_iin("000000000000"));
        assert!(!is_valid_bin("000000000000"));
    }
}
