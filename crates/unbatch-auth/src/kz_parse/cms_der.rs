//! Minimal, strict, pure-Rust ASN.1 BER->DER canonicalizer and parser for Kazakhstan NCA RK
//! X.509 certificates, CMS `SignedData` containers, and `XMLDSig` documents
//! (`#![forbid(unsafe_code)]`, zero external C dependencies).
//!
//! Shared across `OpenNcaLayerHttpVerifier`, `NcaNodeVerifier`, and `unbatch-kalkan-worker` to:
//! 1. Canonicalize BER CMS inputs to strict DER (bounded depth and size) before forwarding
//!    the exact canonical DER bytes to upstream verifiers, eliminating BER-vs-DER differentials.
//! 2. Distinguish attached (encapsulated) CMS from detached CMS and extract real `eContent` bytes.
//! 3. Parse the actual signer X.509 certificate's `Subject` DN (`IIN`/`BIN`/CN/G/O), `Issuer` CN,
//!    `Validity` (`notBefore`/`notAfter`), `SerialNumber`, `BasicConstraints` (`cA`), `KeyUsage`
//!    (`digitalSignature`, `nonRepudiation`), and `ExtendedKeyUsage` (`id-kp-clientAuth`
//!    `1.3.6.1.5.5.7.3.2`) instead of trusting heuristics or echoing the caller's policy.
//! 4. Extract signer X.509 certificates from `XMLDSig` strictly via `roxmltree` (`allow_dtd: false`)
//!    with exact `XMLDSig` namespace verification and enveloped anti-XSW structural checks.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;

use crate::kz_parse::iin_bin::NcaSubjectDn;

/// Maximum raw DER/BER CMS input size (2 MiB).
pub const MAX_CMS_DER_BYTES: usize = 2 * 1024 * 1024;
/// Maximum base64-encoded CMS input size (3 MiB).
pub const MAX_CMS_B64_BYTES: usize = 3 * 1024 * 1024;
/// Maximum `XMLDSig` document size (2 MiB).
pub const MAX_XML_BYTES: usize = 2 * 1024 * 1024;
/// Maximum ASN.1 nesting depth permitted during iterative BER->DER canonicalization.
const MAX_BER_DEPTH: usize = 32;

// ASN.1 DER tags
pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_CONSTRUCTED_OCTET_STRING: u8 = 0x24;
pub const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_BMP_STRING: u8 = 0x1E;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

// Standard OIDs & XMLDSig namespace
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLDSIG_ENVELOPED_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Error returned by the pure-Rust ASN.1 / CMS / X.509 / `XMLDSig` parser module.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KzParseError {
    #[error("{0}")]
    MalformedInput(String),
    #[error("{0}")]
    InvalidIinBin(String),
}

#[cfg(feature = "kz")]
impl From<KzParseError> for crate::error::AuthError {
    fn from(err: KzParseError) -> Self {
        match err {
            KzParseError::MalformedInput(reason) => {
                Self::KzEdsRejected { code: crate::error::KzRejectCode::MalformedInput, reason }
            }
            KzParseError::InvalidIinBin(reason) => {
                Self::KzEdsRejected { code: crate::error::KzRejectCode::InvalidIinBin, reason }
            }
        }
    }
}

/// Key-usage classification parsed directly from an X.509 certificate's `KeyUsage` and `ExtendedKeyUsage` extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParsedCertUsage {
    Auth,
    Sign,
    AuthAndSign,
    Unknown,
}

#[cfg(feature = "kz")]
impl From<ParsedCertUsage> for crate::providers::kz::KzCertUsage {
    fn from(usage: ParsedCertUsage) -> Self {
        match usage {
            ParsedCertUsage::Auth => Self::Auth,
            ParsedCertUsage::Sign => Self::Sign,
            ParsedCertUsage::AuthAndSign => Self::AuthAndSign,
            ParsedCertUsage::Unknown => Self::Unknown,
        }
    }
}

/// Lightweight structural inspection of a canonical DER CMS `ContentInfo` (`SignedData`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmsInspection {
    pub is_detached: bool,
    pub signer_info_count: usize,
}

/// X.509 CA role classified from `BasicConstraints` and `issuer == subject` (never from filenames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509CaRole {
    Root,
    Intermediate,
    EndEntity,
}

/// CMS `SignerIdentifier` parsed from `SignedData.signerInfos` (RFC 5652 §5.3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmsSignerIdentifier {
    /// `IssuerAndSerialNumber` (`SEQUENCE { issuer Name, serialNumber INTEGER }`).
    IssuerAndSerialNumber { issuer_der: Vec<u8>, serial_hex: String },
    /// `[0] IMPLICIT SubjectKeyIdentifier` (`OCTET STRING`).
    SubjectKeyIdentifier(Vec<u8>),
}

/// Parsed metadata from an X.509 certificate DER structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedX509Cert {
    pub serial_hex: String,
    pub issuer_der: Vec<u8>,
    pub subject: NcaSubjectDn,
    pub issuer_cn: Option<String>,
    pub subject_key_identifier: Option<Vec<u8>>,
    pub is_ca: bool,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub key_usage: ParsedCertUsage,
}

/// Parsed structure from a canonicalized CMS `ContentInfo` (`SignedData`) DER blob.
#[derive(Debug, Clone)]
pub struct ParsedCmsSignedData {
    /// Encapsulated payload bytes when the CMS is attached (`eContent` present); `None` if detached.
    pub encapsulated_content: Option<Vec<u8>>,
    /// X.509 certificates embedded in `SignedData.certificates`.
    pub certificates: Vec<ParsedX509Cert>,
    /// Signer identifiers extracted from `SignedData.signerInfos`.
    pub signer_infos: Vec<CmsSignerIdentifier>,
}

/// Decodes a Base64-encoded (optionally line-wrapped or PEM-armored) CMS blob with strict size bounds.
///
/// # Errors
/// Returns [`KzParseError::MalformedInput`] if the input is empty, invalid Base64, or exceeds size limits.
pub fn decode_cms_base64(input: &str) -> Result<Vec<u8>, KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());
    if input.len() > MAX_CMS_B64_BYTES {
        return Err(malformed("CMS base64 input exceeds 3 MiB limit"));
    }
    let mut b64 = String::with_capacity(input.len().min(MAX_CMS_B64_BYTES));
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("-----END ") {
            continue;
        }
        for ch in trimmed.chars() {
            if !ch.is_ascii_whitespace() {
                b64.push(ch);
            }
        }
    }
    if b64.is_empty() {
        return Err(malformed("cms_base64 is empty"));
    }
    let decoded = BASE64_STD.decode(b64.as_bytes()).map_err(|_| malformed("cms_base64 is not valid base64"))?;
    if decoded.is_empty() || decoded.len() > MAX_CMS_DER_BYTES {
        return Err(malformed("decoded CMS exceeds 2 MiB limit or is empty"));
    }
    Ok(decoded)
}

/// Encodes a single DER tag-length-value element into `out`, enforcing the 2 MiB output cap.
///
/// # Errors
/// Returns [`KzParseError::MalformedInput`] if the encoded output would exceed [`MAX_CMS_DER_BYTES`].
pub fn encode_der_tlv(tag: u8, value: &[u8], out: &mut Vec<u8>) -> Result<(), KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());
    let len = value.len();
    let header_len = if len < 0x80 {
        2
    } else if len <= 0xff {
        3
    } else if len <= 0xffff {
        4
    } else if len <= 0xff_ffff {
        5
    } else {
        6
    };
    if out.len().saturating_add(header_len).saturating_add(len) > MAX_CMS_DER_BYTES {
        return Err(malformed("canonical DER output exceeds 2 MiB limit"));
    }
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| malformed("DER length overflow"))?);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).map_err(|_| malformed("DER length overflow"))?);
    } else if len <= 0xffff {
        let len16 = u16::try_from(len).map_err(|_| malformed("DER length overflow"))?;
        out.push(0x82);
        out.extend_from_slice(&len16.to_be_bytes());
    } else if len <= 0xff_ffff {
        let len32 = u32::try_from(len).map_err(|_| malformed("DER length overflow"))?;
        let be = len32.to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&be[1..4]);
    } else {
        let len32 = u32::try_from(len).map_err(|_| malformed("DER element too large"))?;
        out.push(0x84);
        out.extend_from_slice(&len32.to_be_bytes());
    }
    out.extend_from_slice(value);
    Ok(())
}

/// Strictly canonicalizes a single top-level BER/DER ASN.1 element into canonical DER iteratively.
///
/// - Enforces input & output size <= [`MAX_CMS_DER_BYTES`] (2 MiB).
/// - Enforces maximum nesting depth <= `MAX_BER_DEPTH` (32) without recursion (zero stack overflow risk).
/// - Converts indefinite-length constructed elements (`0x80 ... 0x00 0x00`) and non-minimal definite
///   lengths into minimal canonical DER lengths.
/// - Flattens constructed `OCTET STRING` (`0x24`, including nested `0x24`) into a single primitive `0x04`.
/// - Rejects trailing bytes after the top-level TLV, high-tag-number forms, primitive indefinite lengths,
///   and non-OCTET-STRING children inside constructed `OCTET STRING`.
///
/// # Errors
/// Returns [`KzParseError::MalformedInput`] on malformed BER/DER structure, depth overflow, or size-cap violation.
#[expect(clippy::too_many_lines, reason = "iterative ASN.1 BER->DER state machine avoids recursion")]
pub fn ber_to_der(input: &[u8]) -> Result<Vec<u8>, KzParseError> {
    enum FrameKind {
        Constructed { tag: u8, definite_end: Option<usize> },
        OctetString { definite_end: Option<usize> },
    }

    struct BerFrame {
        kind: FrameKind,
        buf: Vec<u8>,
    }

    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());
    if input.is_empty() || input.len() > MAX_CMS_DER_BYTES {
        return Err(malformed("ASN.1 input is empty or exceeds 2 MiB limit"));
    }

    let mut stack: Vec<BerFrame> = Vec::with_capacity(16);
    let mut pos = 0usize;
    let mut root_result: Option<Vec<u8>> = None;

    loop {
        // 1. Close any completed frames on top of the stack.
        while let Some(top) = stack.last() {
            let finished = match top.kind {
                FrameKind::Constructed { definite_end: Some(end), .. }
                | FrameKind::OctetString { definite_end: Some(end) } => {
                    if pos > end {
                        return Err(malformed("ASN.1 child exceeds parent length"));
                    }
                    pos == end
                }
                FrameKind::Constructed { definite_end: None, .. } | FrameKind::OctetString { definite_end: None } => {
                    if pos + 2 <= input.len() && input[pos] == 0x00 && input[pos + 1] == 0x00 {
                        pos += 2;
                        true
                    } else if pos >= input.len() {
                        return Err(malformed("unterminated indefinite-length ASN.1 element"));
                    } else {
                        false
                    }
                }
            };
            if !finished {
                break;
            }

            let Some(frame) = stack.pop() else {
                return Err(malformed("ASN.1 frame stack underflow"));
            };

            match frame.kind {
                FrameKind::Constructed { tag, .. } => {
                    if let Some(parent) = stack.last_mut() {
                        encode_der_tlv(tag, &frame.buf, &mut parent.buf)?;
                    } else {
                        let mut root = Vec::with_capacity(frame.buf.len() + 6);
                        encode_der_tlv(tag, &frame.buf, &mut root)?;
                        root_result = Some(root);
                    }
                }
                FrameKind::OctetString { .. } => match stack.last_mut() {
                    Some(parent) if matches!(parent.kind, FrameKind::OctetString { .. }) => {
                        if parent.buf.len().saturating_add(frame.buf.len()) > MAX_CMS_DER_BYTES {
                            return Err(malformed("constructed OCTET STRING exceeds 2 MiB limit"));
                        }
                        parent.buf.extend_from_slice(&frame.buf);
                    }
                    Some(parent) => {
                        encode_der_tlv(TAG_OCTET_STRING, &frame.buf, &mut parent.buf)?;
                    }
                    None => {
                        let mut root = Vec::with_capacity(frame.buf.len() + 6);
                        encode_der_tlv(TAG_OCTET_STRING, &frame.buf, &mut root)?;
                        root_result = Some(root);
                    }
                },
            }
        }

        // 2. If root TLV completed, verify no trailing bytes exist.
        if let Some(root) = root_result {
            if pos != input.len() {
                return Err(malformed("trailing bytes after top-level ASN.1 element"));
            }
            return Ok(root);
        }

        // 3. Parse next TLV header at `pos`.
        let &tag = input.get(pos).ok_or_else(|| malformed("unexpected EOF reading ASN.1 tag"))?;
        let &len_byte = input.get(pos + 1).ok_or_else(|| malformed("unexpected EOF reading ASN.1 length"))?;
        if tag == 0x00 || (tag & 0x1F) == 0x1F {
            return Err(malformed("unsupported or invalid ASN.1 tag"));
        }
        let is_constructed = (tag & 0x20) != 0;
        let in_octet_parent = matches!(stack.last(), Some(BerFrame { kind: FrameKind::OctetString { .. }, .. }));
        if in_octet_parent && tag != TAG_OCTET_STRING && tag != TAG_CONSTRUCTED_OCTET_STRING {
            return Err(malformed("invalid child tag inside constructed OCTET STRING"));
        }

        let parent_limit = stack
            .iter()
            .rev()
            .find_map(|f| match f.kind {
                FrameKind::Constructed { definite_end, .. } | FrameKind::OctetString { definite_end } => definite_end,
            })
            .unwrap_or(input.len());

        let (definite_end, content_start) = if len_byte == 0x80 {
            if !is_constructed {
                return Err(malformed("indefinite length forbidden on primitive ASN.1 tag"));
            }
            (None, pos + 2)
        } else if (len_byte & 0x80) == 0 {
            let len = usize::from(len_byte);
            let start = pos + 2;
            let end = start.checked_add(len).ok_or_else(|| malformed("ASN.1 length overflow"))?;
            if end > parent_limit || end > input.len() {
                return Err(malformed("ASN.1 length exceeds bounds"));
            }
            (Some(end), start)
        } else {
            let num_octets = usize::from(len_byte & 0x7f);
            if num_octets == 0 || num_octets > 4 {
                return Err(malformed("invalid ASN.1 long-form length octet count"));
            }
            let start = pos + 2 + num_octets;
            let len_bytes = input.get(pos + 2..start).ok_or_else(|| malformed("truncated ASN.1 length"))?;
            let mut len = 0usize;
            for &b in len_bytes {
                len = (len << 8) | usize::from(b);
            }
            if len > MAX_CMS_DER_BYTES {
                return Err(malformed("ASN.1 element exceeds 2 MiB limit"));
            }
            let end = start.checked_add(len).ok_or_else(|| malformed("ASN.1 length overflow"))?;
            if end > parent_limit || end > input.len() {
                return Err(malformed("ASN.1 length exceeds bounds"));
            }
            (Some(end), start)
        };

        pos = content_start;

        if is_constructed {
            if stack.len() >= MAX_BER_DEPTH {
                return Err(malformed("ASN.1 nesting depth exceeds maximum limit"));
            }
            let kind = if tag == TAG_CONSTRUCTED_OCTET_STRING {
                FrameKind::OctetString { definite_end }
            } else {
                FrameKind::Constructed { tag, definite_end }
            };
            stack.push(BerFrame { kind, buf: Vec::new() });
        } else {
            let end = definite_end.ok_or_else(|| malformed("primitive TLV missing definite length"))?;
            let val = &input[pos..end];
            pos = end;

            match stack.last_mut() {
                Some(parent) if matches!(parent.kind, FrameKind::OctetString { .. }) => {
                    if parent.buf.len().saturating_add(val.len()) > MAX_CMS_DER_BYTES {
                        return Err(malformed("constructed OCTET STRING exceeds 2 MiB limit"));
                    }
                    parent.buf.extend_from_slice(val);
                }
                Some(parent) => {
                    encode_der_tlv(tag, val, &mut parent.buf)?;
                }
                None => {
                    let mut root = Vec::with_capacity(val.len() + 6);
                    encode_der_tlv(tag, val, &mut root)?;
                    root_result = Some(root);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Reads a single strictly canonical DER TLV (definite minimal length only).
fn read_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    if tag == 0x00 || (tag & 0x1F) == 0x1F || len_byte == 0x80 {
        return None;
    }
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + num_octets)?;
        // Strict DER: no leading zero byte and long-form length MUST be >= 0x80.
        if len_bytes[0] == 0x00 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None;
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let raw = input.get(..end)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some(DerTlv { tag, raw, value, rest })
}

fn decode_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let read_vlq = |idx: &mut usize| -> Option<u64> {
        let &first = bytes.get(*idx)?;
        // DER forbids leading 0x80 padding bytes in base-128 VLQ subidentifiers.
        if first == 0x80 {
            return None;
        }
        let mut val: u64 = 0;
        let mut steps = 0usize;
        loop {
            let &b = bytes.get(*idx)?;
            *idx += 1;
            steps += 1;
            if steps > 9 {
                return None;
            }
            val = (val << 7) | u64::from(b & 0x7f);
            if (b & 0x80) == 0 {
                return Some(val);
            }
        }
    };

    let first_subid = read_vlq(&mut idx)?;
    let (first_arc, second_arc) = if first_subid < 40 {
        (0u64, first_subid)
    } else if first_subid < 80 {
        (1u64, first_subid - 40)
    } else {
        (2u64, first_subid - 80)
    };
    let mut out = format!("{first_arc}.{second_arc}");
    while idx < bytes.len() {
        let subid = read_vlq(&mut idx)?;
        out.push('.');
        out.push_str(&subid.to_string());
    }
    Some(out)
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | 0x14 | 0x1A => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        TAG_BMP_STRING => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let u16s: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16(&u16s).ok()
        }
        _ => std::str::from_utf8(bytes).ok().map(str::to_owned),
    }
}

/// Inspects a canonical DER CMS `ContentInfo` (`SignedData`) to determine attached vs detached
/// mode and count `signerInfos` entries without requiring full X.509/SignerInfo field parsing.
///
/// # Errors
/// Returns [`KzParseError::MalformedInput`] if `der` is not a structurally valid CMS `SignedData` envelope.
pub fn inspect_cms_signed_data(der: &[u8]) -> Result<CmsInspection, KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());
    let content_info = read_tlv(der).ok_or_else(|| malformed("invalid CMS DER envelope"))?;
    if content_info.tag != TAG_SEQUENCE || !content_info.rest.is_empty() {
        return Err(malformed("CMS ContentInfo must be a single DER SEQUENCE"));
    }
    let content_type = read_tlv(content_info.value).ok_or_else(|| malformed("CMS missing contentType OID"))?;
    if content_type.tag != TAG_OID || decode_oid(content_type.value).as_deref() != Some(OID_SIGNED_DATA) {
        return Err(malformed("CMS ContentInfo is not SignedData (1.2.840.113549.1.7.2)"));
    }
    let content_wrapper = read_tlv(content_type.rest).ok_or_else(|| malformed("CMS missing SignedData [0] wrapper"))?;
    if content_wrapper.tag != 0xA0 || !content_wrapper.rest.is_empty() {
        return Err(malformed("CMS SignedData missing [0] EXPLICIT content"));
    }
    let signed_data = read_tlv(content_wrapper.value).ok_or_else(|| malformed("CMS SignedData body invalid"))?;
    if signed_data.tag != TAG_SEQUENCE || !signed_data.rest.is_empty() {
        return Err(malformed("CMS SignedData body must be a DER SEQUENCE"));
    }

    let version = read_tlv(signed_data.value).ok_or_else(|| malformed("CMS SignedData missing version INTEGER"))?;
    if version.tag != TAG_INTEGER {
        return Err(malformed("CMS SignedData missing version INTEGER"));
    }
    let digest_algs = read_tlv(version.rest).ok_or_else(|| malformed("CMS SignedData missing digestAlgorithms SET"))?;
    if digest_algs.tag != TAG_SET {
        return Err(malformed("CMS SignedData missing digestAlgorithms SET"));
    }
    let encap =
        read_tlv(digest_algs.rest).ok_or_else(|| malformed("CMS SignedData missing encapContentInfo SEQUENCE"))?;
    if encap.tag != TAG_SEQUENCE {
        return Err(malformed("CMS SignedData missing encapContentInfo SEQUENCE"));
    }
    let econtent_type =
        read_tlv(encap.value).ok_or_else(|| malformed("CMS encapContentInfo missing eContentType OID"))?;
    if econtent_type.tag != TAG_OID {
        return Err(malformed("CMS encapContentInfo missing eContentType OID"));
    }
    let is_detached = if econtent_type.rest.is_empty() {
        true
    } else {
        let econtent_tag =
            read_tlv(econtent_type.rest).ok_or_else(|| malformed("CMS encapContentInfo invalid eContent tag"))?;
        if econtent_tag.tag != 0xA0 || !econtent_tag.rest.is_empty() {
            return Err(malformed("CMS encapContentInfo has unexpected eContent tag"));
        }
        false
    };

    let mut cur = encap.rest;
    if !cur.is_empty() {
        let next = read_tlv(cur).ok_or_else(|| malformed("invalid TLV in SignedData"))?;
        if next.tag == 0xA0 {
            cur = next.rest;
        }
    }
    if !cur.is_empty() {
        let next = read_tlv(cur).ok_or_else(|| malformed("invalid TLV in SignedData"))?;
        if next.tag == 0xA1 {
            cur = next.rest;
        }
    }
    let signer_infos_set = read_tlv(cur).ok_or_else(|| malformed("CMS SignedData missing signerInfos SET"))?;
    if signer_infos_set.tag != TAG_SET || !signer_infos_set.rest.is_empty() {
        return Err(malformed("CMS SignedData missing signerInfos SET"));
    }
    let mut signer_cur = signer_infos_set.value;
    let mut signer_info_count = 0usize;
    while !signer_cur.is_empty() {
        let si = read_tlv(signer_cur).ok_or_else(|| malformed("invalid SignerInfo TLV"))?;
        if si.tag != TAG_SEQUENCE {
            return Err(malformed("CMS SignerInfo entry must be a DER SEQUENCE"));
        }
        signer_info_count += 1;
        signer_cur = si.rest;
    }

    Ok(CmsInspection { is_detached, signer_info_count })
}

/// Classifies an X.509 certificate (raw DER or PEM) as Root CA, Intermediate CA, or End-Entity
/// by inspecting its ASN.1 `TBSCertificate` (`BasicConstraints.cA` and `issuer == subject`),
/// NEVER by filename conventions.
///
/// # Errors
/// Returns a static diagnostic string if `raw_file` is not a valid DER or PEM X.509 certificate.
#[expect(clippy::too_many_lines, reason = "linear ASN.1 TBSCertificate walk for CA role classification")]
pub fn classify_x509_ca_role(raw_file: &[u8]) -> Result<X509CaRole, &'static str> {
    let der_owned: Vec<u8>;
    let der_bytes: &[u8] = if let Ok(text) = std::str::from_utf8(raw_file)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut b64 = String::new();
        let mut in_block = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                in_block = true;
                continue;
            }
            if trimmed == "-----END CERTIFICATE-----" {
                break;
            }
            if in_block {
                b64.push_str(trimmed);
            }
        }
        if b64.is_empty() {
            return Err("empty PEM certificate block");
        }
        der_owned = BASE64_STD.decode(b64.as_bytes()).map_err(|_| "invalid PEM base64")?;
        &der_owned
    } else {
        raw_file
    };

    let cert = read_tlv(der_bytes).ok_or("invalid outer certificate DER")?;
    if cert.tag != TAG_SEQUENCE || !cert.rest.is_empty() {
        return Err("certificate must be a single DER SEQUENCE");
    }
    let tbs = read_tlv(cert.value).ok_or("invalid TBSCertificate")?;
    if tbs.tag != TAG_SEQUENCE {
        return Err("TBSCertificate must be a DER SEQUENCE");
    }

    let first = read_tlv(tbs.value).ok_or("truncated TBSCertificate")?;
    let mut is_v3 = false;
    let serial = if first.tag == 0xA0 {
        let ver = read_tlv(first.value).ok_or("invalid X.509 version")?;
        is_v3 = ver.tag == TAG_INTEGER && ver.value == [2];
        read_tlv(first.rest).ok_or("missing serialNumber")?
    } else {
        first
    };
    if serial.tag != TAG_INTEGER {
        return Err("invalid serialNumber");
    }
    let sig_alg = read_tlv(serial.rest).ok_or("missing signature algorithm")?;
    let issuer = read_tlv(sig_alg.rest).ok_or("missing issuer Name")?;
    if issuer.tag != TAG_SEQUENCE {
        return Err("issuer must be a DER SEQUENCE");
    }
    let validity = read_tlv(issuer.rest).ok_or("missing validity")?;
    let subject = read_tlv(validity.rest).ok_or("missing subject Name")?;
    if subject.tag != TAG_SEQUENCE {
        return Err("subject must be a DER SEQUENCE");
    }
    let spki = read_tlv(subject.rest).ok_or("missing subjectPublicKeyInfo")?;
    let mut cur = spki.rest;

    let mut basic_constraints_ca: Option<bool> = None;
    while !cur.is_empty() {
        let field = read_tlv(cur).ok_or("invalid trailing TBSCertificate field")?;
        cur = field.rest;
        if field.tag == 0xA3 {
            let exts_seq = read_tlv(field.value).ok_or("invalid extensions wrapper")?;
            if exts_seq.tag != TAG_SEQUENCE {
                return Err("extensions must be a DER SEQUENCE");
            }
            let mut ext_cur = exts_seq.value;
            while !ext_cur.is_empty() {
                let ext = read_tlv(ext_cur).ok_or("invalid Extension")?;
                ext_cur = ext.rest;
                if ext.tag != TAG_SEQUENCE {
                    continue;
                }
                let oid_tlv = read_tlv(ext.value).ok_or("invalid Extension OID")?;
                if oid_tlv.tag != TAG_OID {
                    continue;
                }
                let Some(oid) = decode_oid(oid_tlv.value) else {
                    continue;
                };
                if oid == OID_BASIC_CONSTRAINTS {
                    let next = read_tlv(oid_tlv.rest).ok_or("truncated BasicConstraints ext")?;
                    let extn_val = if next.tag == TAG_BOOLEAN {
                        read_tlv(next.rest).ok_or("missing BasicConstraints extnValue")?
                    } else {
                        next
                    };
                    if extn_val.tag != TAG_OCTET_STRING {
                        return Err("BasicConstraints extnValue must be OCTET STRING");
                    }
                    let bc_seq = read_tlv(extn_val.value).ok_or("invalid BasicConstraints SEQUENCE")?;
                    if bc_seq.tag != TAG_SEQUENCE {
                        return Err("BasicConstraints must be SEQUENCE");
                    }
                    if bc_seq.value.is_empty() {
                        basic_constraints_ca = Some(false);
                    } else {
                        let first_bc = read_tlv(bc_seq.value).ok_or("invalid BasicConstraints field")?;
                        if first_bc.tag == TAG_BOOLEAN {
                            basic_constraints_ca = Some(first_bc.value.first().is_some_and(|&b| b != 0));
                        } else {
                            basic_constraints_ca = Some(false);
                        }
                    }
                }
            }
        }
    }

    let is_self_signed = issuer.raw == subject.raw;
    let is_ca = match basic_constraints_ca {
        Some(ca) => ca,
        // Legacy X.509 v1 root certificates have no extensions; only treat self-signed v1 as CA.
        None => !is_v3 && is_self_signed,
    };
    if !is_ca {
        return Ok(X509CaRole::EndEntity);
    }
    if is_self_signed { Ok(X509CaRole::Root) } else { Ok(X509CaRole::Intermediate) }
}

/// Canonicalizes a BER/DER CMS `ContentInfo` (`SignedData`) to strict DER and parses it.
///
/// Returns `(canonical_der_bytes, parsed)` so callers (such as `OpenNcaLayerHttpVerifier` and
/// `NcaNodeVerifier`) forward the **exact** canonical DER bytes to the crypto verifier,
/// eliminating BER-vs-DER parser differentials.
///
/// # Errors
/// Returns [`KzParseError`] if BER canonicalization or CMS `SignedData` parsing fails.
pub fn canonicalize_and_parse_cms_signed_data(cms_ber: &[u8]) -> Result<(Vec<u8>, ParsedCmsSignedData), KzParseError> {
    let canonical = ber_to_der(cms_ber)?;
    let parsed = parse_canonical_cms_signed_data(&canonical)?;
    Ok((canonical, parsed))
}

/// Parses a DER/BER-encoded CMS `ContentInfo` (`SignedData`) to extract encapsulated content
/// (if attached), all embedded X.509 certificates, and all `SignerInfo` identifiers.
///
/// # Errors
/// Returns [`KzParseError`] if BER canonicalization or CMS `SignedData` parsing fails.
#[cfg(test)]
pub fn parse_cms_signed_data(cms_der: &[u8]) -> Result<ParsedCmsSignedData, KzParseError> {
    let (_, parsed) = canonicalize_and_parse_cms_signed_data(cms_der)?;
    Ok(parsed)
}

#[expect(clippy::too_many_lines, reason = "canonical CMS SignedData DER grammar parser")]
fn parse_canonical_cms_signed_data(cms_der: &[u8]) -> Result<ParsedCmsSignedData, KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());

    let content_info = read_tlv(cms_der).ok_or_else(|| malformed("invalid CMS DER envelope"))?;
    if content_info.tag != TAG_SEQUENCE || !content_info.rest.is_empty() {
        return Err(malformed("CMS ContentInfo must be a single SEQUENCE with no trailing bytes"));
    }

    let oid_tlv = read_tlv(content_info.value).ok_or_else(|| malformed("CMS missing contentType OID"))?;
    if oid_tlv.tag != TAG_OID || decode_oid(oid_tlv.value).as_deref() != Some(OID_SIGNED_DATA) {
        return Err(malformed("CMS contentType is not id-signedData (1.2.840.113549.1.7.2)"));
    }

    let content_wrapper = read_tlv(oid_tlv.rest).ok_or_else(|| malformed("CMS missing SignedData [0] wrapper"))?;
    if content_wrapper.tag != 0xA0 || !content_wrapper.rest.is_empty() {
        return Err(malformed("CMS SignedData must be a single [0] wrapper with no trailing bytes"));
    }

    let signed_data = read_tlv(content_wrapper.value).ok_or_else(|| malformed("CMS SignedData SEQUENCE invalid"))?;
    if signed_data.tag != TAG_SEQUENCE || !signed_data.rest.is_empty() {
        return Err(malformed("CMS SignedData must be a single SEQUENCE with no trailing bytes"));
    }

    // SignedData ::= SEQUENCE {
    //   version INTEGER,
    //   digestAlgorithms SET OF AlgorithmIdentifier,
    //   encapContentInfo EncapsulatedContentInfo,
    //   certificates [0] IMPLICIT CertificateSet OPTIONAL,
    //   crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
    //   signerInfos SignerInfos
    // }
    let version = read_tlv(signed_data.value).ok_or_else(|| malformed("SignedData missing version"))?;
    if version.tag != TAG_INTEGER {
        return Err(malformed("SignedData version must be INTEGER"));
    }
    let digest_algs = read_tlv(version.rest).ok_or_else(|| malformed("SignedData missing digestAlgorithms"))?;
    if digest_algs.tag != TAG_SET {
        return Err(malformed("SignedData digestAlgorithms must be SET"));
    }
    let encap = read_tlv(digest_algs.rest).ok_or_else(|| malformed("SignedData missing encapContentInfo"))?;
    if encap.tag != TAG_SEQUENCE {
        return Err(malformed("SignedData encapContentInfo must be SEQUENCE"));
    }

    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING OPTIONAL }
    let econtent_type = read_tlv(encap.value).ok_or_else(|| malformed("encapContentInfo missing eContentType"))?;
    if econtent_type.tag != TAG_OID {
        return Err(malformed("encapContentInfo eContentType must be OID"));
    }
    let encapsulated_content = if econtent_type.rest.is_empty() {
        None
    } else {
        let econtent_ctx = read_tlv(econtent_type.rest).ok_or_else(|| malformed("invalid eContent [0]"))?;
        if econtent_ctx.tag != 0xA0 || !econtent_ctx.rest.is_empty() {
            return Err(malformed("encapContentInfo eContent must be a single [0] wrapper"));
        }
        // Because `ber_to_der` already flattened constructed OCTET STRINGs (0x24 -> 0x04),
        // canonical DER eContent MUST be a single primitive OCTET STRING.
        let oct = read_tlv(econtent_ctx.value).ok_or_else(|| malformed("invalid eContent OCTET STRING"))?;
        if oct.tag != TAG_OCTET_STRING || !oct.rest.is_empty() {
            return Err(malformed("encapContentInfo eContent must contain a single OCTET STRING"));
        }
        Some(oct.value.to_vec())
    };

    // Enforce canonical SignedData field order:
    // optional single [0] certificates -> optional single [1] crls -> required single signerInfos SET (no trailing fields).
    let mut certificates = Vec::new();
    let mut signer_infos = Vec::new();
    let mut seen_certs = false;
    let mut seen_crls = false;
    let mut seen_signer_infos = false;
    let mut cursor = encap.rest;

    while !cursor.is_empty() {
        if seen_signer_infos {
            return Err(malformed("unexpected trailing field after SignedData.signerInfos"));
        }
        let field = read_tlv(cursor).ok_or_else(|| malformed("invalid TLV in SignedData"))?;
        match field.tag {
            0xA0 => {
                if seen_certs || seen_crls {
                    return Err(malformed("duplicate or out-of-order SignedData.certificates [0]"));
                }
                seen_certs = true;
                let mut cert_cursor = field.value;
                while !cert_cursor.is_empty() {
                    let cert_tlv = read_tlv(cert_cursor)
                        .ok_or_else(|| malformed("invalid certificate TLV in SignedData.certificates"))?;
                    if cert_tlv.tag == TAG_SEQUENCE {
                        // Fail closed if ANY embedded X.509 certificate fails strict parsing.
                        let parsed = parse_canonical_x509_certificate(cert_tlv.raw)?;
                        certificates.push(parsed);
                    }
                    cert_cursor = cert_tlv.rest;
                }
            }
            0xA1 => {
                if seen_crls {
                    return Err(malformed("duplicate SignedData.crls [1]"));
                }
                seen_crls = true;
            }
            TAG_SET => {
                seen_signer_infos = true;
                let mut si_cursor = field.value;
                while !si_cursor.is_empty() {
                    let si_tlv = read_tlv(si_cursor).ok_or_else(|| malformed("invalid SignerInfo TLV"))?;
                    if si_tlv.tag != TAG_SEQUENCE {
                        return Err(malformed("CMS SignerInfo must be a SEQUENCE"));
                    }
                    signer_infos.push(parse_signer_info(si_tlv.value)?);
                    si_cursor = si_tlv.rest;
                }
            }
            _ => {
                return Err(malformed("unexpected field tag in CMS SignedData"));
            }
        }
        cursor = field.rest;
    }

    if !seen_signer_infos {
        return Err(malformed("CMS SignedData missing signerInfos SET"));
    }

    Ok(ParsedCmsSignedData { encapsulated_content, certificates, signer_infos })
}

fn parse_signer_info(si_value: &[u8]) -> Result<CmsSignerIdentifier, KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());

    let version = read_tlv(si_value).ok_or_else(|| malformed("SignerInfo missing version"))?;
    if version.tag != TAG_INTEGER {
        return Err(malformed("SignerInfo version must be INTEGER"));
    }
    let sid = read_tlv(version.rest).ok_or_else(|| malformed("SignerInfo missing SignerIdentifier"))?;
    let parsed_sid = match sid.tag {
        TAG_SEQUENCE => {
            // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
            let issuer = read_tlv(sid.value).ok_or_else(|| malformed("IssuerAndSerialNumber missing issuer"))?;
            if issuer.tag != TAG_SEQUENCE {
                return Err(malformed("IssuerAndSerialNumber issuer must be SEQUENCE"));
            }
            let serial =
                read_tlv(issuer.rest).ok_or_else(|| malformed("IssuerAndSerialNumber missing serialNumber"))?;
            if serial.tag != TAG_INTEGER || serial.value.is_empty() || !serial.rest.is_empty() {
                return Err(malformed("IssuerAndSerialNumber serialNumber must be a single non-empty INTEGER"));
            }
            let serial_hex = hex::encode(strip_leading_zero_pad(serial.value));
            CmsSignerIdentifier::IssuerAndSerialNumber { issuer_der: issuer.value.to_vec(), serial_hex }
        }
        0x80 => {
            // subjectKeyIdentifier [0] IMPLICIT SubjectKeyIdentifier (primitive OCTET STRING)
            // Note: constructed 0xA0 SKI is intentionally rejected (unsupported by oncl-pki and non-DER).
            if sid.value.is_empty() {
                return Err(malformed("SignerIdentifier subjectKeyIdentifier cannot be empty"));
            }
            CmsSignerIdentifier::SubjectKeyIdentifier(sid.value.to_vec())
        }
        _ => return Err(malformed("unsupported CMS SignerIdentifier tag")),
    };

    // Validate remaining SignerInfo structure (RFC 5652 §5.3) and reject trailing bytes:
    // digestAlgorithm SEQUENCE, optional [0] signedAttrs, signatureAlgorithm SEQUENCE,
    // signature OCTET STRING, optional [1] unsignedAttrs.
    let digest_alg = read_tlv(sid.rest).ok_or_else(|| malformed("SignerInfo missing digestAlgorithm"))?;
    if digest_alg.tag != TAG_SEQUENCE {
        return Err(malformed("SignerInfo digestAlgorithm must be SEQUENCE"));
    }
    let next = read_tlv(digest_alg.rest).ok_or_else(|| malformed("SignerInfo missing signatureAlgorithm"))?;
    let sig_alg = if next.tag == 0xA0 {
        read_tlv(next.rest).ok_or_else(|| malformed("SignerInfo missing signatureAlgorithm after signedAttrs"))?
    } else {
        next
    };
    if sig_alg.tag != TAG_SEQUENCE {
        return Err(malformed("SignerInfo signatureAlgorithm must be SEQUENCE"));
    }
    let signature = read_tlv(sig_alg.rest).ok_or_else(|| malformed("SignerInfo missing signature OCTET STRING"))?;
    if signature.tag != TAG_OCTET_STRING {
        return Err(malformed("SignerInfo signature must be OCTET STRING"));
    }
    if !signature.rest.is_empty() {
        let unsigned_attrs = read_tlv(signature.rest).ok_or_else(|| malformed("SignerInfo trailing garbage"))?;
        if unsigned_attrs.tag != 0xA1 || !unsigned_attrs.rest.is_empty() {
            return Err(malformed("SignerInfo unexpected trailing field"));
        }
    }

    Ok(parsed_sid)
}

/// Strictly binds a CMS `SignedData.signerInfos` entry to its matching embedded X.509 certificate.
///
/// Security invariants:
/// - Fails closed (`None`) when `signer_infos` is empty or ambiguous (more than one `SignerInfo`).
/// - Matches strictly by `IssuerAndSerialNumber` (`issuer_der` + normalized `serial_hex`) or
///   `[0] subjectKeyIdentifier` against the certificate's `2.5.29.14` extension.
/// - Fails closed (`None`) if zero certificates match OR if more than one certificate matches
///   the same `SignerIdentifier` (defends against duplicate-serial/SKI cert stuffing).
/// - Fails closed (`None`) if the matched certificate is a CA (`BasicConstraints cA=TRUE`).
#[must_use]
pub fn select_signer_cert<'a>(
    certs: &'a [ParsedX509Cert],
    signer_infos: &[CmsSignerIdentifier],
) -> Option<&'a ParsedX509Cert> {
    if signer_infos.len() != 1 || certs.is_empty() {
        return None;
    }
    let sid = &signer_infos[0];
    let mut matches = certs.iter().filter(|cert| cert_matches_signer_id(cert, sid));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    if first.is_ca {
        return None;
    }
    Some(first)
}

fn cert_matches_signer_id(cert: &ParsedX509Cert, sid: &CmsSignerIdentifier) -> bool {
    match sid {
        CmsSignerIdentifier::IssuerAndSerialNumber { issuer_der, serial_hex } => {
            cert.issuer_der == *issuer_der
                && normalize_serial_hex(&cert.serial_hex).eq_ignore_ascii_case(normalize_serial_hex(serial_hex))
        }
        CmsSignerIdentifier::SubjectKeyIdentifier(ski) => {
            !ski.is_empty() && cert.subject_key_identifier.as_deref() == Some(ski.as_slice())
        }
    }
}

fn normalize_serial_hex(s: &str) -> &str {
    let trimmed = s.trim().trim_prefix("0x").trim_prefix("0X");
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() && !trimmed.is_empty() { "0" } else { stripped }
}

/// Parses a DER/BER-encoded X.509 v1/v3 certificate into NCA RK identity & key-usage metadata.
///
/// # Errors
/// Returns [`KzParseError`] if BER canonicalization, ASN.1 structure, or Subject DN validation fails.
pub fn parse_x509_certificate(cert_der: &[u8]) -> Result<ParsedX509Cert, KzParseError> {
    let canonical = ber_to_der(cert_der)?;
    parse_canonical_x509_certificate(&canonical)
}

#[expect(clippy::too_many_lines, reason = "canonical X.509 TBSCertificate and extension parser")]
fn parse_canonical_x509_certificate(cert_der: &[u8]) -> Result<ParsedX509Cert, KzParseError> {
    let malformed = |msg: &str| KzParseError::MalformedInput(msg.into());

    let cert_seq = read_tlv(cert_der).ok_or_else(|| malformed("invalid X.509 certificate DER"))?;
    if cert_seq.tag != TAG_SEQUENCE || !cert_seq.rest.is_empty() {
        return Err(malformed("X.509 Certificate must be a single SEQUENCE with no trailing bytes"));
    }

    let tbs = read_tlv(cert_seq.value).ok_or_else(|| malformed("X.509 missing TBSCertificate"))?;
    if tbs.tag != TAG_SEQUENCE {
        return Err(malformed("X.509 TBSCertificate must be a SEQUENCE"));
    }
    let cert_sig_alg = read_tlv(tbs.rest).ok_or_else(|| malformed("X.509 missing signatureAlgorithm"))?;
    if cert_sig_alg.tag != TAG_SEQUENCE {
        return Err(malformed("X.509 signatureAlgorithm must be a SEQUENCE"));
    }
    let cert_sig_val = read_tlv(cert_sig_alg.rest).ok_or_else(|| malformed("X.509 missing signatureValue"))?;
    if cert_sig_val.tag != TAG_BIT_STRING || !cert_sig_val.rest.is_empty() {
        return Err(malformed("X.509 signatureValue must be a final BIT STRING with no trailing bytes"));
    }

    let first = read_tlv(tbs.value).ok_or_else(|| malformed("TBSCertificate empty"))?;
    let serial_tlv = if first.tag == 0xA0 {
        // Explicit [0] version present (X.509 v2/v3)
        read_tlv(first.rest).ok_or_else(|| malformed("TBSCertificate missing serialNumber"))?
    } else {
        first
    };
    if serial_tlv.tag != TAG_INTEGER || serial_tlv.value.is_empty() {
        return Err(malformed("TBSCertificate serialNumber must be non-empty INTEGER"));
    }
    let serial_bytes = strip_leading_zero_pad(serial_tlv.value);
    let serial_hex = hex::encode(serial_bytes);

    let sig_alg = read_tlv(serial_tlv.rest).ok_or_else(|| malformed("TBSCertificate missing signature alg"))?;
    let issuer_tlv = read_tlv(sig_alg.rest).ok_or_else(|| malformed("TBSCertificate missing issuer"))?;
    if issuer_tlv.tag != TAG_SEQUENCE {
        return Err(malformed("TBSCertificate issuer must be SEQUENCE"));
    }
    let validity_tlv = read_tlv(issuer_tlv.rest).ok_or_else(|| malformed("TBSCertificate missing validity"))?;
    if validity_tlv.tag != TAG_SEQUENCE {
        return Err(malformed("TBSCertificate validity must be SEQUENCE"));
    }
    let subject_tlv = read_tlv(validity_tlv.rest).ok_or_else(|| malformed("TBSCertificate missing subject"))?;
    if subject_tlv.tag != TAG_SEQUENCE {
        return Err(malformed("TBSCertificate subject must be SEQUENCE"));
    }
    let spki_tlv =
        read_tlv(subject_tlv.rest).ok_or_else(|| malformed("TBSCertificate missing subjectPublicKeyInfo"))?;
    if spki_tlv.tag != TAG_SEQUENCE {
        return Err(malformed("TBSCertificate subjectPublicKeyInfo must be SEQUENCE"));
    }

    let issuer_der = issuer_tlv.value.to_vec();
    let issuer_dn = parse_x509_name(issuer_tlv.value);
    let subject = parse_x509_name(subject_tlv.value);
    if subject.has_conflicting_id {
        return Err(KzParseError::InvalidIinBin(
            "X.509 Subject DN contains conflicting duplicate IIN or BIN attributes".into(),
        ));
    }
    let (not_before, not_after) = parse_x509_validity(validity_tlv.value);

    let mut has_client_auth_eku = false;
    let mut has_digital_signature_ku = false;
    let mut has_non_repudiation_ku = false;
    let mut is_ca = false;
    let mut subject_key_identifier = None;

    let mut cur = spki_tlv.rest;
    while !cur.is_empty() {
        let opt = read_tlv(cur).ok_or_else(|| malformed("malformed optional field in TBSCertificate"))?;
        if opt.tag == 0xA3 {
            // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension
            let ext_seq = read_tlv(opt.value).ok_or_else(|| malformed("malformed Extensions SEQUENCE"))?;
            if ext_seq.tag != TAG_SEQUENCE || !ext_seq.rest.is_empty() {
                return Err(malformed("X.509 Extensions must be a single SEQUENCE"));
            }
            let mut ecur = ext_seq.value;
            while !ecur.is_empty() {
                let ext = read_tlv(ecur).ok_or_else(|| malformed("malformed X.509 Extension TLV"))?;
                if ext.tag != TAG_SEQUENCE {
                    return Err(malformed("X.509 Extension must be SEQUENCE"));
                }
                let (oid, extn_val) = parse_extension(ext.value).ok_or_else(|| malformed("malformed Extension"))?;
                match oid.as_str() {
                    OID_SUBJECT_KEY_IDENTIFIER => {
                        subject_key_identifier = parse_subject_key_identifier(extn_val);
                    }
                    OID_BASIC_CONSTRAINTS if parse_basic_constraints_is_ca(extn_val) => {
                        is_ca = true;
                    }
                    OID_KEY_USAGE => {
                        let (ds, nr) = parse_key_usage_bits(extn_val);
                        has_digital_signature_ku |= ds;
                        has_non_repudiation_ku |= nr;
                    }
                    OID_EXT_KEY_USAGE if parse_eku_has_oid(extn_val, OID_EKU_CLIENT_AUTH) => {
                        has_client_auth_eku = true;
                    }
                    _ => {}
                }
                ecur = ext.rest;
            }
        }
        cur = opt.rest;
    }

    let key_usage = if is_ca {
        ParsedCertUsage::Unknown
    } else {
        let can_auth = has_client_auth_eku && has_digital_signature_ku;
        let can_sign = has_non_repudiation_ku;
        match (can_auth, can_sign) {
            (true, true) => ParsedCertUsage::AuthAndSign,
            (true, false) => ParsedCertUsage::Auth,
            (false, true) => ParsedCertUsage::Sign,
            (false, false) => ParsedCertUsage::Unknown,
        }
    };

    Ok(ParsedX509Cert {
        serial_hex,
        issuer_der,
        subject,
        issuer_cn: issuer_dn.common_name,
        subject_key_identifier,
        is_ca,
        not_before,
        not_after,
        key_usage,
    })
}

fn is_allowed_xmldsig_transform(alg: &str) -> bool {
    matches!(
        alg,
        XMLDSIG_ENVELOPED_TRANSFORM
            | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
            | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
            | "http://www.w3.org/2001/10/xml-exc-c14n#"
            | "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
            | "http://www.w3.org/2006/12/xml-c14n11"
            | "http://www.w3.org/2006/12/xml-c14n11#WithComments"
    )
}

fn exact_one<T>(mut iter: impl Iterator<Item = T>) -> Option<T> {
    let first = iter.next()?;
    if iter.next().is_some() { None } else { Some(first) }
}

fn node_has_id_attr(node: roxmltree::Node<'_, '_>, target_id: &str) -> bool {
    node.attributes().any(|a| matches!(a.name(), "Id" | "ID" | "id") && a.value() == target_id)
}

/// Validates that `signed_xml` has NO DTD/XXE, exactly one `<ds:Signature>` as a direct child
/// of the root element, a single `<ds:Reference>` covering the root (`URI=""` or unique `#<root-id>`),
/// and strictly `enveloped-signature` (+ optional standard C14N) transforms (defends against XML
/// Signature Wrapping / Duplicate-ID / XPath-filter attacks).
///
/// # Errors
/// Returns [`KzParseError::MalformedInput`] if the XML violates size, DTD, signature placement, or transform invariants.
pub fn validate_enveloped_xml_structure(signed_xml: &str) -> Result<(), KzParseError> {
    let malformed = |reason: &str| KzParseError::MalformedInput(reason.into());
    if signed_xml.trim().is_empty() || signed_xml.len() > MAX_XML_BYTES {
        return Err(malformed("signed XML is empty or exceeds 2 MiB limit"));
    }
    let opts = roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(signed_xml, opts)
        .map_err(|e| malformed(&format!("invalid XML document: {e}")))?;

    let root = doc.root_element();
    let sig = exact_one(doc.descendants().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Signature"
    }))
    .ok_or_else(|| malformed("XML must contain exactly 1 XMLDSig <Signature> element"))?;
    if sig.parent() != Some(root) {
        return Err(malformed("XMLDSig <Signature> must be a direct child of the document root element"));
    }

    let signed_info = exact_one(sig.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "SignedInfo"
    }))
    .ok_or_else(|| malformed("XMLDSig <Signature> must contain exactly 1 <SignedInfo>"))?;

    let reference = exact_one(signed_info.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Reference"
    }))
    .ok_or_else(|| malformed("XMLDSig <SignedInfo> must contain exactly 1 <Reference> covering the root"))?;
    // Absent `URI` attribute means externally-supplied context, NOT root enveloped document.
    let Some(uri) = reference.attribute("URI") else {
        return Err(malformed("XMLDSig <Reference> missing required URI attribute"));
    };
    if !uri.is_empty() {
        let Some(target_id) = uri.strip_prefix('#').filter(|id| !id.is_empty()) else {
            return Err(malformed("XMLDSig <Reference URI> does not cover the root document element"));
        };
        if !node_has_id_attr(root, target_id) {
            return Err(malformed("XMLDSig <Reference URI> does not cover the root document element"));
        }
        // Defend against Duplicate-ID XSW (#5/#6): reject if any other element shares `target_id`.
        if doc.descendants().any(|n| n.is_element() && n != root && node_has_id_attr(n, target_id)) {
            return Err(malformed("XMLDSig duplicate element ID detected for <Reference URI>"));
        }
    }

    let transforms = exact_one(reference.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Transforms"
    }))
    .ok_or_else(|| malformed("XMLDSig <Reference> must contain exactly 1 <Transforms> element"))?;
    let mut has_enveloped_transform = false;
    for child in transforms.children().filter(roxmltree::Node::is_element) {
        if child.tag_name().namespace() != Some(XMLDSIG_NS) || child.tag_name().name() != "Transform" {
            return Err(malformed("XMLDSig <Transforms> contains unexpected child element"));
        }
        let Some(alg) = child.attribute("Algorithm") else {
            return Err(malformed("XMLDSig <Transform> missing Algorithm attribute"));
        };
        if !is_allowed_xmldsig_transform(alg) {
            return Err(malformed(
                "XMLDSig <Transform> uses disallowed algorithm (only enveloped-signature and C14N are permitted)",
            ));
        }
        if alg == XMLDSIG_ENVELOPED_TRANSFORM {
            has_enveloped_transform = true;
        }
    }
    if !has_enveloped_transform {
        return Err(malformed("XMLDSig <Reference> missing enveloped-signature transform"));
    }
    Ok(())
}

/// Strictly extracts the signer X.509 DER certificate from an `XMLDSig` document using `roxmltree`
/// (`allow_dtd: false`, exact `XMLDSig` namespace `http://www.w3.org/2000/09/xmldsig#`).
///
/// Security invariants:
/// - Rejects XML documents exceeding [`MAX_XML_BYTES`] (2 MiB) or containing DTDs/entities.
/// - Enforces exact `XMLDSig` namespace `http://www.w3.org/2000/09/xmldsig#` and strictly walks
///   the direct child path `ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate`.
/// - Immune to processing-instruction smuggling (`<?open <!-- ?>`), quoted `/>` attributes,
///   decoy namespaces, and XML comments/CDATA.
/// - Properly decodes XML character references such as `&#13;` / `&#xD;` produced by Apache
///   Santuario / `KalkanCrypt` / `OpenNCALayer` line-wrapped Base64.
/// - Filters out CA certificates (`BasicConstraints cA=TRUE`) unconditionally (including when
///   only a single certificate is present) and fails closed unless exactly one unique non-CA
///   end-entity certificate remains.
#[must_use]
pub fn extract_x509_from_xml(signed_xml: &str) -> Option<Vec<u8>> {
    if signed_xml.is_empty() || signed_xml.len() > MAX_XML_BYTES {
        return None;
    }
    let opts = roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(signed_xml, opts).ok()?;

    let sig = exact_one(doc.descendants().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "Signature"
    }))?;
    if sig.parent() != Some(doc.root_element()) {
        return None;
    }

    let key_info = exact_one(sig.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "KeyInfo"
    }))?;

    let x509_data = exact_one(key_info.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "X509Data"
    }))?;

    let mut decoded: Vec<(Vec<u8>, ParsedX509Cert)> = Vec::new();
    for cert_node in x509_data.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == Some(XMLDSIG_NS) && n.tag_name().name() == "X509Certificate"
    }) {
        // Reject nested elements inside <ds:X509Certificate>.
        if cert_node.children().any(|c| c.is_element()) {
            return None;
        }
        let mut b64 = String::new();
        for child in cert_node.children() {
            if let Some(t) = child.text() {
                for ch in t.chars() {
                    if !ch.is_ascii_whitespace() {
                        b64.push(ch);
                    }
                }
            }
        }
        if b64.is_empty() {
            return None;
        }
        let raw_der = BASE64_STD.decode(b64.as_bytes()).ok()?;
        let canonical_der = ber_to_der(&raw_der).ok()?;
        let parsed = parse_canonical_x509_certificate(&canonical_der).ok()?;
        decoded.push((canonical_der, parsed));
    }

    // Filter out CA certificates unconditionally (even when `decoded.len() == 1`!),
    // and fail closed unless a single unique non-CA end-entity DER certificate remains
    // (comparing full canonical DER bytes so two certs with identical metadata but different
    // public keys / signatures can NEVER collide).
    let mut end_entities = decoded.into_iter().filter(|(_, cert)| !cert.is_ca);
    let (first_der, _first_cert) = end_entities.next()?;
    if end_entities.any(|(other_der, _)| other_der != first_der) {
        return None;
    }
    Some(first_der)
}

fn strip_leading_zero_pad(mut bytes: &[u8]) -> &[u8] {
    while bytes.len() > 1 && bytes[0] == 0x00 {
        bytes = &bytes[1..];
    }
    bytes
}

fn parse_subject_key_identifier(extn_val: &[u8]) -> Option<Vec<u8>> {
    let oct = read_tlv(extn_val)?;
    if oct.tag != TAG_OCTET_STRING || oct.value.is_empty() || !oct.rest.is_empty() {
        return None;
    }
    Some(oct.value.to_vec())
}

fn parse_basic_constraints_is_ca(extn_val: &[u8]) -> bool {
    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
    let Some(seq) = read_tlv(extn_val) else {
        return false;
    };
    if seq.tag != TAG_SEQUENCE || seq.value.is_empty() || !seq.rest.is_empty() {
        return false;
    }
    let Some(first) = read_tlv(seq.value) else {
        return false;
    };
    first.tag == TAG_BOOLEAN && first.value.len() == 1 && first.value[0] != 0x00
}

fn parse_x509_name(mut name_seq_value: &[u8]) -> NcaSubjectDn {
    let mut out = NcaSubjectDn::default();
    let mut iin_conflict = false;
    let mut bin_conflict = false;

    while !name_seq_value.is_empty() {
        let Some(rdn_set) = read_tlv(name_seq_value) else {
            break;
        };
        name_seq_value = rdn_set.rest;
        if rdn_set.tag != TAG_SET {
            continue;
        }
        let mut rdn_cur = rdn_set.value;
        while !rdn_cur.is_empty() {
            let Some(ava) = read_tlv(rdn_cur) else {
                break;
            };
            rdn_cur = ava.rest;
            if ava.tag != TAG_SEQUENCE {
                continue;
            }
            let Some(oid_tlv) = read_tlv(ava.value) else {
                continue;
            };
            if oid_tlv.tag != TAG_OID {
                continue;
            }
            let Some(val_tlv) = read_tlv(oid_tlv.rest) else {
                continue;
            };
            let Some(oid) = decode_oid(oid_tlv.value) else {
                continue;
            };
            let Some(val) = decode_asn1_string(val_tlv.tag, val_tlv.value) else {
                continue;
            };
            let val = val.trim().to_owned();
            if val.is_empty() {
                continue;
            }
            match oid.as_str() {
                "2.5.4.5" => {
                    if let Some(s) = val.strip_prefix("IIN").or_else(|| val.strip_prefix("iin")) {
                        let candidate = s.trim().to_owned();
                        if !candidate.is_empty() {
                            match &out.iin {
                                Some(prev) if prev != &candidate => iin_conflict = true,
                                None if !iin_conflict => out.iin = Some(candidate),
                                _ => {}
                            }
                        }
                    }
                }
                "2.5.4.11" => {
                    if let Some(s) = val.strip_prefix("BIN").or_else(|| val.strip_prefix("bin")) {
                        let candidate = s.trim().to_owned();
                        if !candidate.is_empty() {
                            match &out.bin {
                                Some(prev) if prev != &candidate => bin_conflict = true,
                                None if !bin_conflict => out.bin = Some(candidate),
                                _ => {}
                            }
                        }
                    }
                }
                "2.5.4.3" => out.common_name = Some(val),
                "2.5.4.4" => out.surname = Some(val),
                "2.5.4.42" => out.given_name = Some(val),
                "2.5.4.10" => out.organization = Some(val),
                "2.5.4.6" => out.country = Some(val),
                "1.2.840.113549.1.9.1" => out.email = Some(val),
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

fn parse_x509_validity(validity_value: &[u8]) -> (Option<i64>, Option<i64>) {
    let Some(nb) = read_tlv(validity_value) else {
        return (None, None);
    };
    let Some(na) = read_tlv(nb.rest) else {
        return (parse_asn1_time(nb.tag, nb.value), None);
    };
    if !na.rest.is_empty() {
        return (None, None);
    }
    (parse_asn1_time(nb.tag, nb.value), parse_asn1_time(na.tag, na.value))
}

fn parse_ascii_digits(slice: &str) -> Option<i64> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

/// Parses an ASN.1 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) value into Unix seconds.
#[must_use]
pub fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    if !bytes.is_ascii() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            if s.len() != 13 || !s.ends_with('Z') {
                return None;
            }
            let yy = parse_ascii_digits(s.get(0..2)?)?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, s.get(2..12)?)
        }
        TAG_GENERALIZED_TIME => {
            if s.len() < 15 || !s.ends_with('Z') {
                return None;
            }
            let tail = s.get(14..s.len() - 1)?;
            if !tail.is_empty() {
                let frac = tail.strip_prefix('.')?;
                if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            let year = parse_ascii_digits(s.get(0..4)?)?;
            (year, s.get(4..14)?)
        }
        _ => return None,
    };
    let month = u32::try_from(parse_ascii_digits(rest.get(0..2)?)?).ok()?;
    let day = u32::try_from(parse_ascii_digits(rest.get(2..4)?)?).ok()?;
    let hour = parse_ascii_digits(rest.get(4..6)?)?;
    let min = parse_ascii_digits(rest.get(6..8)?)?;
    let sec = parse_ascii_digits(rest.get(8..10)?)?;
    civil_to_unix_secs(year, month, day, hour, min, sec)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Converts a UTC civil date/time (year `1970..=9999`) to Unix epoch seconds using checked arithmetic.
#[must_use]
pub fn civil_to_unix_secs(year: i64, month: u32, day: u32, hour: i64, min: i64, sec: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y.rem_euclid(400)).ok()?;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era.checked_mul(146_097)?.checked_add(i64::try_from(doe).ok()?)?.checked_sub(719_468)?;
    days.checked_mul(86_400)?.checked_add(hour.checked_mul(3600)?)?.checked_add(min.checked_mul(60)?)?.checked_add(sec)
}

fn parse_extension(ext_value: &[u8]) -> Option<(String, &[u8])> {
    let oid_tlv = read_tlv(ext_value)?;
    if oid_tlv.tag != TAG_OID {
        return None;
    }
    let oid = decode_oid(oid_tlv.value)?;
    let next = read_tlv(oid_tlv.rest)?;
    // Optional BOOLEAN critical (tag 0x01)
    let oct = if next.tag == TAG_BOOLEAN { read_tlv(next.rest)? } else { next };
    if oct.tag != TAG_OCTET_STRING || !oct.rest.is_empty() {
        return None;
    }
    Some((oid, oct.value))
}

/// Returns `(digital_signature, non_repudiation)` from a `KeyUsage` BIT STRING extension.
fn parse_key_usage_bits(extn_val: &[u8]) -> (bool, bool) {
    // KeyUsage ::= BIT STRING { digitalSignature (0), nonRepudiation (1), ... }
    // Bit 0 is MSB (0x80), bit 1 (nonRepudiation/contentCommitment) is 0x40 of the first content byte.
    let Some(bs) = read_tlv(extn_val) else {
        return (false, false);
    };
    if bs.tag != TAG_BIT_STRING || !bs.rest.is_empty() || bs.value.len() < 2 {
        return (false, false);
    }
    let unused_bits = bs.value[0];
    if unused_bits > 7 {
        return (false, false);
    }
    let total_bits = (bs.value.len() - 1) * 8 - usize::from(unused_bits);
    let ds = total_bits >= 1 && (bs.value[1] & 0x80) != 0;
    let nr = total_bits >= 2 && (bs.value[1] & 0x40) != 0;
    (ds, nr)
}

fn parse_eku_has_oid(extn_val: &[u8], expected_oid: &str) -> bool {
    // ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId (OID)
    let Some(seq) = read_tlv(extn_val) else {
        return false;
    };
    if seq.tag != TAG_SEQUENCE || !seq.rest.is_empty() {
        return false;
    }
    let mut cur = seq.value;
    while !cur.is_empty() {
        let Some(item) = read_tlv(cur) else {
            return false;
        };
        if item.tag == TAG_OID && decode_oid(item.value).as_deref() == Some(expected_oid) {
            return true;
        }
        cur = item.rest;
    }
    false
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test DER fixtures and assertions")]
pub(crate) mod test_der {
    use super::*;

    pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_der_tlv(tag, value, &mut out).unwrap();
        out
    }

    pub fn der_oid(arcs: &[u64]) -> Vec<u8> {
        let first_val = arcs[0] * 40 + arcs[1];
        let mut body = Vec::new();
        let push_vlq = |v: u64, dst: &mut Vec<u8>| {
            let mut buf = Vec::new();
            let mut n = v;
            buf.push(u8::try_from(n & 0x7f).unwrap_or(0));
            n >>= 7;
            while n > 0 {
                buf.push(u8::try_from(n & 0x7f).unwrap_or(0) | 0x80);
                n >>= 7;
            }
            buf.reverse();
            dst.extend_from_slice(&buf);
        };
        push_vlq(first_val, &mut body);
        for &arc in &arcs[2..] {
            push_vlq(arc, &mut body);
        }
        der_tlv(TAG_OID, &body)
    }

    fn der_rdn(oid: &[u64], value: &str) -> Vec<u8> {
        let mut ava = der_oid(oid);
        ava.extend_from_slice(&der_tlv(TAG_UTF8_STRING, value.as_bytes()));
        der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &ava))
    }

    #[expect(clippy::too_many_arguments, reason = "synthetic X.509 test certificate builder")]
    pub fn build_test_nca_cert_full(
        serial: &[u8],
        iin: &str,
        bin: Option<&str>,
        cn: &str,
        has_auth: bool,
        has_sign: bool,
        not_before_utc: &str,
        not_after_utc: &str,
        ski: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_INTEGER, &[0x02])));
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, serial));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        let issuer = der_rdn(&[2, 5, 4, 3], "NCA RK GOST 2022");
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &issuer));
        let mut val = der_tlv(TAG_UTC_TIME, not_before_utc.as_bytes());
        val.extend_from_slice(&der_tlv(TAG_UTC_TIME, not_after_utc.as_bytes()));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val));
        let mut subj = Vec::new();
        subj.extend_from_slice(&der_rdn(&[2, 5, 4, 3], cn));
        subj.extend_from_slice(&der_rdn(&[2, 5, 4, 5], &format!("IIN{iin}")));
        if let Some(b) = bin {
            subj.extend_from_slice(&der_rdn(&[2, 5, 4, 11], &format!("BIN{b}")));
        }
        subj.extend_from_slice(&der_rdn(&[2, 5, 4, 10], "TOO UNBATCH"));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &subj));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        let mut exts = Vec::new();
        if let Some(ski_bytes) = ski {
            let mut ski_ext = der_oid(&[2, 5, 29, 14]);
            ski_ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &der_tlv(TAG_OCTET_STRING, ski_bytes)));
            exts.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ski_ext));
        }
        if has_auth || has_sign {
            let (unused, bits) = match (has_auth, has_sign) {
                (true | false, true) => (6u8, 0xC0u8), // digitalSignature | nonRepudiation
                (true, false) => (7u8, 0x80u8),        // digitalSignature
                (false, false) => unreachable!(),
            };
            let mut ku_ext = der_oid(&[2, 5, 29, 15]);
            ku_ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &der_tlv(TAG_BIT_STRING, &[unused, bits])));
            exts.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ku_ext));
        }
        if has_auth {
            let mut eku_ext = der_oid(&[2, 5, 29, 37]);
            let eku_seq = der_tlv(TAG_SEQUENCE, &der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 2]));
            eku_ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &eku_seq));
            exts.extend_from_slice(&der_tlv(TAG_SEQUENCE, &eku_ext));
        }
        tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(TAG_SEQUENCE, &exts)));

        let mut cert = der_tlv(TAG_SEQUENCE, &tbs);
        cert.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        cert.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0x01]));
        der_tlv(TAG_SEQUENCE, &cert)
    }

    #[expect(clippy::too_many_arguments, reason = "synthetic X.509 test certificate builder")]
    pub fn build_test_nca_cert_with_ski(
        serial: &[u8],
        iin: &str,
        bin: Option<&str>,
        cn: &str,
        auth_cert: bool,
        not_before_utc: &str,
        not_after_utc: &str,
        ski: Option<&[u8]>,
    ) -> Vec<u8> {
        build_test_nca_cert_full(serial, iin, bin, cn, auth_cert, !auth_cert, not_before_utc, not_after_utc, ski)
    }

    pub fn build_test_nca_cert(
        serial: &[u8],
        iin: &str,
        bin: Option<&str>,
        cn: &str,
        auth_cert: bool,
        not_before_utc: &str,
        not_after_utc: &str,
    ) -> Vec<u8> {
        build_test_nca_cert_with_ski(serial, iin, bin, cn, auth_cert, not_before_utc, not_after_utc, None)
    }

    pub fn build_signer_info_issuer_serial(serial: &[u8]) -> Vec<u8> {
        let mut si = Vec::new();
        si.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        let issuer = der_tlv(TAG_SEQUENCE, &der_rdn(&[2, 5, 4, 3], "NCA RK GOST 2022"));
        let mut ias = issuer;
        ias.extend_from_slice(&der_tlv(TAG_INTEGER, serial));
        si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ias));
        si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])));
        si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        si.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x01, 0x02]));
        der_tlv(TAG_SEQUENCE, &si)
    }

    pub fn build_signer_info_ski(ski: &[u8]) -> Vec<u8> {
        let mut si = Vec::new();
        si.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x03]));
        si.extend_from_slice(&der_tlv(0x80, ski));
        si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])));
        si.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        si.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x01, 0x02]));
        der_tlv(TAG_SEQUENCE, &si)
    }

    pub fn build_test_cms_multi(
        certs_der: &[&[u8]],
        signer_infos_der: &[&[u8]],
        attached_payload: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut sd = Vec::new();
        sd.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        sd.extend_from_slice(&der_tlv(TAG_SET, &[]));
        let mut encap = der_oid(&[1, 2, 840, 113_549, 1, 7, 1]);
        if let Some(payload) = attached_payload {
            encap.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_OCTET_STRING, payload)));
        }
        sd.extend_from_slice(&der_tlv(TAG_SEQUENCE, &encap));
        let mut certs_concat = Vec::new();
        for c in certs_der {
            certs_concat.extend_from_slice(c);
        }
        sd.extend_from_slice(&der_tlv(0xA0, &certs_concat));
        let mut sis_concat = Vec::new();
        for si in signer_infos_der {
            sis_concat.extend_from_slice(si);
        }
        sd.extend_from_slice(&der_tlv(TAG_SET, &sis_concat));

        let mut ci = der_oid(&[1, 2, 840, 113_549, 1, 7, 2]);
        ci.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_SEQUENCE, &sd)));
        der_tlv(TAG_SEQUENCE, &ci)
    }

    pub fn build_test_cms(cert_der: &[u8], serial: &[u8], attached_payload: Option<&[u8]>) -> Vec<u8> {
        let si = build_signer_info_issuer_serial(serial);
        build_test_cms_multi(&[cert_der], &[&si], attached_payload)
    }

    #[test]
    fn parses_attached_detached_and_universal_gost2022_certs() {
        let auth_serial = [0x00, 0xde, 0xad, 0xbe, 0xef, 0x01];
        let auth_cert = build_test_nca_cert(
            &auth_serial,
            "900101300123",
            Some("240540001234"),
            "ИВАНОВ ИВАН",
            true,
            "250101000000Z",
            "300101000000Z",
        );
        let attached_cms = build_test_cms(&auth_cert, &auth_serial, Some(b"{\"v\":1,\"action\":\"login\"}"));
        let parsed = parse_cms_signed_data(&attached_cms).unwrap();
        assert_eq!(parsed.encapsulated_content.as_deref(), Some(b"{\"v\":1,\"action\":\"login\"}".as_slice()));
        let c = select_signer_cert(&parsed.certificates, &parsed.signer_infos).unwrap();
        assert_eq!(c.serial_hex, "deadbeef01");
        assert_eq!(c.key_usage, ParsedCertUsage::Auth);

        let sign_serial = [0x12, 0x34];
        let sign_cert = build_test_nca_cert(
            &sign_serial,
            "900101300123",
            None,
            "SIGN ONLY",
            false,
            "250101000000Z",
            "300101000000Z",
        );
        let detached_cms = build_test_cms(&sign_cert, &sign_serial, None);
        let parsed_det = parse_cms_signed_data(&detached_cms).unwrap();
        assert!(parsed_det.encapsulated_content.is_none());
        let sc = select_signer_cert(&parsed_det.certificates, &parsed_det.signer_infos).unwrap();
        assert_eq!(sc.key_usage, ParsedCertUsage::Sign);

        // Universal GOST 2022 cert with both clientAuth EKU + digitalSignature + nonRepudiation -> AuthAndSign!
        let univ_cert = build_test_nca_cert_full(
            &[0x77, 0x88],
            "900101300123",
            None,
            "UNIVERSAL GOST",
            true,
            true,
            "250101000000Z",
            "300101000000Z",
            None,
        );
        let parsed_univ = parse_x509_certificate(&univ_cert).unwrap();
        assert_eq!(parsed_univ.key_usage, ParsedCertUsage::AuthAndSign);
        #[cfg(feature = "kz")]
        {
            let usage: crate::providers::kz::KzCertUsage = parsed_univ.key_usage.into();
            assert!(usage.satisfies(crate::providers::kz::KzKeyUsagePolicy::AuthOnly));
            assert!(usage.satisfies(crate::providers::kz::KzKeyUsagePolicy::SignOnly));
        }
    }

    #[test]
    fn signer_info_strict_binding_issuer_serial_ski_and_fail_closed_cases() {
        let decoy_auth = build_test_nca_cert_with_ski(
            &[0xaa, 0xbb],
            "900101300123",
            None,
            "DECOY AUTH",
            true,
            "250101000000Z",
            "300101000000Z",
            Some(&[0x11, 0x22, 0x33, 0x44]),
        );
        let real_sign = build_test_nca_cert_with_ski(
            &[0xcc, 0xdd],
            "900101300123",
            None,
            "REAL SIGN",
            false,
            "250101000000Z",
            "300101000000Z",
            Some(&[0x55, 0x66, 0x77, 0x88]),
        );

        let si_serial = build_signer_info_issuer_serial(&[0xcc, 0xdd]);
        let cms_serial = build_test_cms_multi(&[&decoy_auth, &real_sign], &[&si_serial], Some(b"payload"));
        let parsed_serial = parse_cms_signed_data(&cms_serial).unwrap();
        let selected = select_signer_cert(&parsed_serial.certificates, &parsed_serial.signer_infos).unwrap();
        assert_eq!(selected.serial_hex, "ccdd");
        assert_eq!(selected.key_usage, ParsedCertUsage::Sign);

        let si_ski = build_signer_info_ski(&[0x55, 0x66, 0x77, 0x88]);
        let cms_ski = build_test_cms_multi(&[&decoy_auth, &real_sign], &[&si_ski], Some(b"payload"));
        let parsed_ski = parse_cms_signed_data(&cms_ski).unwrap();
        let selected_ski = select_signer_cert(&parsed_ski.certificates, &parsed_ski.signer_infos).unwrap();
        assert_eq!(selected_ski.serial_hex, "ccdd");

        // Empty signerInfos -> None
        let cms_empty_si = build_test_cms_multi(&[&decoy_auth], &[], Some(b"payload"));
        let parsed_empty = parse_cms_signed_data(&cms_empty_si).unwrap();
        assert!(select_signer_cert(&parsed_empty.certificates, &parsed_empty.signer_infos).is_none());

        // Absent cert -> None
        let si_missing = build_signer_info_issuer_serial(&[0xff, 0xee]);
        let cms_missing = build_test_cms_multi(&[&decoy_auth], &[&si_missing], Some(b"payload"));
        let parsed_missing = parse_cms_signed_data(&cms_missing).unwrap();
        assert!(select_signer_cert(&parsed_missing.certificates, &parsed_missing.signer_infos).is_none());

        // Duplicate matching cert -> None (even if identical or forged)
        let forged_same_serial = build_test_nca_cert(
            &[0xcc, 0xdd],
            "900101300123",
            None,
            "FORGED AUTH SAME SERIAL",
            true,
            "250101000000Z",
            "300101000000Z",
        );
        let cms_dup = build_test_cms_multi(&[&forged_same_serial, &real_sign], &[&si_serial], Some(b"payload"));
        let parsed_dup = parse_cms_signed_data(&cms_dup).unwrap();
        assert!(select_signer_cert(&parsed_dup.certificates, &parsed_dup.signer_infos).is_none());

        // CA cert as signer MUST be rejected!
        let ca = build_test_ca_cert(&[0x99], "NCA RK GOST 2022");
        let cms_ca = build_test_cms(&ca, &[0x99], Some(b"payload"));
        let parsed_ca = parse_cms_signed_data(&cms_ca).unwrap();
        assert!(select_signer_cert(&parsed_ca.certificates, &parsed_ca.signer_infos).is_none());

        // Constructed 0xA0 SKI MUST be rejected (unsupported by oncl-pki).
        let mut si_bad_ski = Vec::new();
        si_bad_ski.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x03]));
        si_bad_ski.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_OCTET_STRING, &[0x55, 0x66])));
        si_bad_ski.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])));
        si_bad_ski.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        si_bad_ski.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &[0x01, 0x02]));
        let si_bad_ski_seq = der_tlv(TAG_SEQUENCE, &si_bad_ski);
        let cms_bad_ski = build_test_cms_multi(&[&real_sign], &[&si_bad_ski_seq], Some(b"payload"));
        assert!(parse_cms_signed_data(&cms_bad_ski).is_err());
    }

    fn build_test_ca_cert(serial: &[u8], cn: &str) -> Vec<u8> {
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_INTEGER, &[0x02])));
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, serial));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_rdn(&[2, 5, 4, 3], cn)));
        let mut val = der_tlv(TAG_UTC_TIME, b"250101000000Z");
        val.extend_from_slice(&der_tlv(TAG_UTC_TIME, b"350101000000Z"));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_rdn(&[2, 5, 4, 3], cn)));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        let mut bc_ext = der_oid(&[2, 5, 29, 19]);
        bc_ext.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0xff]));
        let bc_val = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_BOOLEAN, &[0xff]));
        bc_ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &bc_val));
        tbs.extend_from_slice(&der_tlv(0xA3, &der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SEQUENCE, &bc_ext))));

        let mut cert = der_tlv(TAG_SEQUENCE, &tbs);
        cert.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 1, 11])));
        cert.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0x01]));
        der_tlv(TAG_SEQUENCE, &cert)
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive XMLDSig X.509 extraction security test cases")]
    fn xml_x509_extraction_blocks_pi_smuggling_quoted_attrs_decoy_ns_ca_only_and_handles_cr_entities() {
        let decoy_auth = build_test_nca_cert(
            &[0xaa, 0x01],
            "900101300123",
            None,
            "DECOY AUTH",
            true,
            "250101000000Z",
            "300101000000Z",
        );
        let real_sign = build_test_nca_cert(
            &[0xbb, 0x02],
            "900101300123",
            None,
            "REAL SIGN",
            false,
            "250101000000Z",
            "300101000000Z",
        );
        let ca_cert = build_test_ca_cert(&[0x01], "NCA RK CA");

        let decoy_b64 = BASE64_STD.encode(&decoy_auth);
        let sign_b64 = BASE64_STD.encode(&real_sign);
        let ca_b64 = BASE64_STD.encode(&ca_cert);

        // 1. Decoy in XML comment and document body BEFORE <ds:Signature> MUST be ignored.
        let xml_with_comment_decoy = format!(
            "<doc><!-- <X509Certificate>{decoy_b64}</X509Certificate> -->\
             <data><X509Certificate>{decoy_b64}</X509Certificate></data>\
             <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature></doc>"
        );
        let extracted = extract_x509_from_xml(&xml_with_comment_decoy).unwrap();
        let parsed = parse_x509_certificate(&extracted).unwrap();
        assert_eq!(parsed.serial_hex, "bb02");
        assert_eq!(parsed.key_usage, ParsedCertUsage::Sign);

        // 2. Processing Instruction comment smuggling:
        //    `<?open <!-- ?> ... <?close --> ?>` wrapping real <ds:Signature> + decoy inside PI MUST NOT spoof!
        let xml_pi_smuggling = format!(
            "<doc>\
             <?decoy <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{decoy_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature> ?>\
             <?open <!-- ?>\
             <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature>\
             <?close --> ?>\
             </doc>"
        );
        let extracted_pi = extract_x509_from_xml(&xml_pi_smuggling).unwrap();
        let parsed_pi = parse_x509_certificate(&extracted_pi).unwrap();
        assert_eq!(parsed_pi.serial_hex, "bb02");
        assert_eq!(parsed_pi.key_usage, ParsedCertUsage::Sign);

        // 3. Quoted `/>` attribute on <ds:Signature> + decoy namespace <evil:Signature>:
        let xml_quoted_attr_and_decoy_ns = format!(
            "<doc xmlns:ext=\"http://ext.example\" xmlns:evil=\"http://evil.example\">\
             <evil:Signature><evil:KeyInfo><evil:X509Data><evil:X509Certificate>{decoy_b64}</evil:X509Certificate></evil:X509Data></evil:KeyInfo></evil:Signature>\
             <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" ext:a=\"/>\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature></doc>"
        );
        let extracted_attr = extract_x509_from_xml(&xml_quoted_attr_and_decoy_ns).unwrap();
        let parsed_attr = parse_x509_certificate(&extracted_attr).unwrap();
        assert_eq!(parsed_attr.serial_hex, "bb02");
        assert_eq!(parsed_attr.key_usage, ParsedCertUsage::Sign);

        // 4. CA-only XMLDSig MUST be rejected even when decoded.len() == 1!
        let xml_ca_only = format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{ca_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature></doc>"
        );
        assert!(extract_x509_from_xml(&xml_ca_only).is_none());

        // 5. Apache Santuario / KalkanCrypt `&#13;\n` and `&#xD;\n` line-wrapped base64 MUST succeed!
        let wrapped_sign_b64: String =
            sign_b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("&#13;\n");
        let xml_santuario = format!(
            "<doc><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <KeyInfo><X509Data><X509Certificate>{wrapped_sign_b64}&#xD;\n</X509Certificate></X509Data></KeyInfo>\
             </Signature></doc>"
        );
        let extracted_sant = extract_x509_from_xml(&xml_santuario).unwrap();
        assert_eq!(parse_x509_certificate(&extracted_sant).unwrap().serial_hex, "bb02");

        // 6. Stuffed decoy AUTH cert alongside real SIGN cert inside <ds:X509Data> MUST fail closed.
        let xml_stuffed = format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{decoy_b64}</ds:X509Certificate>\
             <ds:X509Certificate>{sign_b64}</ds:X509Certificate>\
             </ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        );
        assert!(extract_x509_from_xml(&xml_stuffed).is_none());

        // 7. Multiple <ds:Signature> elements MUST fail closed.
        let xml_two_sigs = format!(
            "<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{decoy_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>\
             <ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>\
             </doc>"
        );
        assert!(extract_x509_from_xml(&xml_two_sigs).is_none());

        // 8. Legitimate leaf + CA chain uniquely selects the leaf.
        let xml_chain = format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{ca_b64}</ds:X509Certificate>\
             <ds:X509Certificate>{sign_b64}</ds:X509Certificate>\
             </ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        );
        let extracted_chain = extract_x509_from_xml(&xml_chain).unwrap();
        let parsed_chain = parse_x509_certificate(&extracted_chain).unwrap();
        assert_eq!(parsed_chain.serial_hex, "bb02");
        assert!(!parsed_chain.is_ca);

        // 9. DTD / entity declaration MUST be rejected (`allow_dtd: false`).
        let xml_dtd = format!(
            "<!DOCTYPE doc [<!ENTITY x \"abc\">]><doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{sign_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
             </ds:Signature></doc>"
        );
        assert!(extract_x509_from_xml(&xml_dtd).is_none());

        // 10. Two distinct end-entity DER certs sharing identical ParsedX509Cert fields (different signature bytes)
        //     MUST fail closed (dedup compares full canonical DER bytes, not just parsed metadata!).
        let mut altered_sign = real_sign.clone();
        *altered_sign.last_mut().unwrap() ^= 0x02;
        assert_eq!(parse_x509_certificate(&real_sign).unwrap(), parse_x509_certificate(&altered_sign).unwrap());
        let altered_b64 = BASE64_STD.encode(&altered_sign);
        let xml_same_meta_diff_der = format!(
            "<doc><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:KeyInfo><ds:X509Data>\
             <ds:X509Certificate>{sign_b64}</ds:X509Certificate>\
             <ds:X509Certificate>{altered_b64}</ds:X509Certificate>\
             </ds:X509Data></ds:KeyInfo></ds:Signature></doc>"
        );
        assert!(extract_x509_from_xml(&xml_same_meta_diff_der).is_none());
    }

    #[test]
    fn ber_to_der_stops_stack_overflow_dos_and_closes_ber_der_differential() {
        // Deeply nested constructed OCTET STRING (200 levels > MAX_BER_DEPTH) must cleanly return Err, never overflow stack!
        let mut deep_ber = Vec::new();
        for _ in 0..200 {
            deep_ber.extend_from_slice(&[0x24, 0x80]);
        }
        deep_ber.extend_from_slice(&[0x04, 0x01, 0x41]);
        for _ in 0..200 {
            deep_ber.extend_from_slice(&[0x00, 0x00]);
        }
        assert!(matches!(ber_to_der(&deep_ber), Err(KzParseError::MalformedInput(_))));

        // Indefinite-length constructed OCTET STRING flattens cleanly into primitive OCTET STRING.
        let chunked = [0x24, 0x80, 0x04, 0x02, b'h', b'i', 0x04, 0x01, b'!', 0x00, 0x00];
        let canon = ber_to_der(&chunked).unwrap();
        assert_eq!(canon, vec![0x04, 0x03, b'h', b'i', b'!']);

        // Non-minimal BER length (0x81 0x03 instead of 0x03) normalizes to identical canonical DER.
        let non_minimal = [0x30, 0x81, 0x03, 0x02, 0x01, 0x07];
        let canon2 = ber_to_der(&non_minimal).unwrap();
        assert_eq!(canon2, vec![0x30, 0x03, 0x02, 0x01, 0x07]);

        // Trailing bytes rejected.
        let trailing = [0x02, 0x01, 0x07, 0x00];
        assert!(ber_to_der(&trailing).is_err());
    }

    #[test]
    fn rejects_malformed_encap_content_utf8_time_panic_and_bad_oids() {
        // Multi-byte UTF-8 inside GeneralizedTime MUST NOT panic on char-boundary slicing!
        let multibyte_time = "2025010100000\u{0410}Z".as_bytes(); // Cyrillic 'А' crosses byte 14
        assert!(parse_asn1_time(TAG_GENERALIZED_TIME, multibyte_time).is_none());
        assert!(parse_asn1_time(TAG_GENERALIZED_TIME, b"+0250101000000Z").is_none());

        // OID arc-2 >= 80 (e.g. 2.999.3 -> first subid = 1079 = 0x88 0x37) and leading 0x80 rejection.
        let oid_2_999_3 = der_oid(&[2, 999, 3]);
        let tlv = read_tlv(&oid_2_999_3).unwrap();
        assert_eq!(decode_oid(tlv.value).as_deref(), Some("2.999.3"));
        assert!(decode_oid(&[0x2A, 0x80, 0x01]).is_none()); // leading 0x80 forbidden in DER

        // Unexpected tag inside encapContentInfo must fail closed.
        let mut sd = Vec::new();
        sd.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        sd.extend_from_slice(&der_tlv(TAG_SET, &[]));
        let mut bad_encap = der_oid(&[1, 2, 840, 113_549, 1, 7, 1]);
        bad_encap.extend_from_slice(&der_tlv(0xA1, &[0x01, 0x02]));
        sd.extend_from_slice(&der_tlv(TAG_SEQUENCE, &bad_encap));
        sd.extend_from_slice(&der_tlv(TAG_SET, &[]));
        let mut ci = der_oid(&[1, 2, 840, 113_549, 1, 7, 2]);
        ci.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_SEQUENCE, &sd)));
        let cms = der_tlv(TAG_SEQUENCE, &ci);
        assert!(matches!(parse_cms_signed_data(&cms), Err(KzParseError::MalformedInput(_))));

        // Corrupt certificate inside SignedData.certificates MUST fail closed (never silently skipped!).
        let bad_cert = der_tlv(TAG_SEQUENCE, &[0x02, 0x01, 0x01]);
        let good_cert =
            build_test_nca_cert(&[0x01], "900101300123", None, "GOOD", true, "250101000000Z", "300101000000Z");
        let si = build_signer_info_issuer_serial(&[0x01]);
        let cms_corrupt_cert = build_test_cms_multi(&[&bad_cert, &good_cert], &[&si], Some(b"ok"));
        assert!(parse_cms_signed_data(&cms_corrupt_cert).is_err());

        // Impossible calendar dates, year bounds & garbage ASN.1 times must be rejected.
        assert!(civil_to_unix_secs(2025, 2, 29, 0, 0, 0).is_none());
        assert!(civil_to_unix_secs(2024, 2, 29, 0, 0, 0).is_some());
        assert!(civil_to_unix_secs(1969, 12, 31, 23, 59, 59).is_none());
        assert!(civil_to_unix_secs(10000, 1, 1, 0, 0, 0).is_none());
        assert!(parse_asn1_time(TAG_UTC_TIME, b"250101000000GARBAGEZ").is_none());
        assert!(parse_asn1_time(TAG_GENERALIZED_TIME, b"20250101000000.abcZ").is_none());
        assert!(parse_asn1_time(TAG_GENERALIZED_TIME, b"20250101000000.123Z").is_some());
    }

    #[test]
    fn inspect_cms_signed_data_agrees_with_full_parser_across_modes() {
        let cert1 =
            build_test_nca_cert(&[0x01], "900101300123", None, "SIGNER ONE", true, "250101000000Z", "300101000000Z");
        let cert2 =
            build_test_nca_cert(&[0x02], "900101300124", None, "SIGNER TWO", true, "250101000000Z", "300101000000Z");
        let si1 = build_signer_info_issuer_serial(&[0x01]);
        let si2 = build_signer_info_issuer_serial(&[0x02]);

        let attached = build_test_cms(&cert1, &[0x01], Some(b"payload"));
        let detached = build_test_cms(&cert1, &[0x01], None);
        let multi_signer = build_test_cms_multi(&[&cert1, &cert2], &[&si1, &si2], Some(b"multi"));
        let zero_signer = build_test_cms_multi(&[&cert1], &[], None);

        // SignedData with optional [1] CRLs and no [0] certificates.
        let mut sd_with_crl = Vec::new();
        sd_with_crl.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        sd_with_crl.extend_from_slice(&der_tlv(TAG_SET, &[]));
        sd_with_crl.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_oid(&[1, 2, 840, 113_549, 1, 7, 1])));
        sd_with_crl.extend_from_slice(&der_tlv(0xA1, &der_tlv(TAG_SEQUENCE, &[])));
        sd_with_crl.extend_from_slice(&der_tlv(TAG_SET, &si1));
        let mut ci_with_crl = der_oid(&[1, 2, 840, 113_549, 1, 7, 2]);
        ci_with_crl.extend_from_slice(&der_tlv(0xA0, &der_tlv(TAG_SEQUENCE, &sd_with_crl)));
        let crl_only_detached = der_tlv(TAG_SEQUENCE, &ci_with_crl);

        for (case, expected_detached, expected_signers) in [
            (attached, false, 1usize),
            (detached, true, 1usize),
            (multi_signer, false, 2usize),
            (zero_signer, true, 0usize),
            (crl_only_detached, true, 1usize),
        ] {
            let (canonical, parsed) = canonicalize_and_parse_cms_signed_data(&case).unwrap();
            let insp = inspect_cms_signed_data(&canonical).unwrap();
            assert_eq!(insp.is_detached, expected_detached);
            assert_eq!(insp.signer_info_count, expected_signers);
            assert_eq!(insp.is_detached, parsed.encapsulated_content.is_none());
            assert_eq!(insp.signer_info_count, parsed.signer_infos.len());
        }

        // Trailing bytes and non-SignedData OID must be rejected by lightweight inspector too.
        assert!(inspect_cms_signed_data(&[0x30, 0x00]).is_err());
        assert!(inspect_cms_signed_data(b"not-asn1").is_err());
    }
}
