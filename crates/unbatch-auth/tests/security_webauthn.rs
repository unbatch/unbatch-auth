#![cfg(feature = "webauthn")]
#![expect(clippy::unwrap_used, clippy::panic, reason = "integration test assertions")]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value as CborValue;
use ring::rand::SystemRandom;
use ring::rsa::{KeyPair as RsaKeyPair, PublicKeyComponents as RsaPubKeyComponents};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    RSA_PKCS1_SHA256,
};
use sha2::{Digest, Sha256};
use unbatch_auth::AuthError;
use unbatch_auth::providers::webauthn::{
    AssertionOutcome, AuthenticationChallengeState, AuthenticationCredentialResponse, AuthenticatorAssertionResponse,
    AuthenticatorAttestationResponse, CoseAlgorithm, MAX_PAYLOAD_BYTES, MemoryWebAuthnStore,
    RegistrationCredentialResponse, WebAuthnConfig, WebAuthnCredentialRecord, WebAuthnCredentialStore,
    WebAuthnProvider,
};

/// Throwaway test-only 2048-bit RSA PKCS#8 DER keypair generated exclusively for RS256 unit testing.
const TEST_RSA_2048_PKCS8_DER: &[u8] = &[
    0x30, 0x82, 0x04, 0xbc, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x04, 0x82, 0x04, 0xa6, 0x30, 0x82, 0x04, 0xa2, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00,
    0xe0, 0xb1, 0x34, 0xb7, 0x63, 0xad, 0x96, 0x02, 0x60, 0x74, 0x54, 0xff, 0x85, 0x38, 0x20, 0xd8, 0xf0, 0xc1, 0xeb,
    0x87, 0x49, 0x0d, 0x79, 0xdb, 0x9d, 0x6c, 0x21, 0x97, 0xd5, 0xd3, 0xcf, 0x7d, 0xd6, 0x09, 0x6f, 0x8f, 0x2d, 0xb2,
    0x5c, 0x33, 0x43, 0x1c, 0x8c, 0x1b, 0xe4, 0x24, 0x3c, 0x6c, 0x04, 0xdd, 0xae, 0x63, 0x74, 0xff, 0x63, 0x75, 0xc4,
    0xfc, 0x32, 0xea, 0x55, 0x07, 0x46, 0xde, 0x42, 0x87, 0xf6, 0x6b, 0xf1, 0xb1, 0x0f, 0x26, 0xf0, 0x98, 0xe7, 0xf8,
    0x4d, 0xa0, 0xb6, 0xa4, 0x17, 0x37, 0x79, 0x3c, 0xfc, 0xc3, 0xec, 0xd7, 0xd0, 0xd9, 0x18, 0xbc, 0x16, 0xe1, 0x4f,
    0xab, 0x17, 0xaf, 0x2a, 0xe7, 0x2d, 0x21, 0x77, 0x59, 0x4d, 0x30, 0xf6, 0x69, 0xb2, 0x3b, 0x79, 0xa4, 0x46, 0x72,
    0x74, 0xb9, 0x8c, 0x03, 0xfc, 0xba, 0xaa, 0xc8, 0xb6, 0x86, 0x95, 0xbf, 0x76, 0xf6, 0x9d, 0xd5, 0x19, 0x98, 0x47,
    0x89, 0xd8, 0x05, 0x67, 0xcb, 0xe9, 0x4f, 0x6c, 0xb4, 0x23, 0x1a, 0x2a, 0x44, 0x72, 0x56, 0xb3, 0x80, 0x7e, 0x17,
    0x42, 0x29, 0xb6, 0x6f, 0x42, 0x27, 0xff, 0xfd, 0xc6, 0xc0, 0xaf, 0x37, 0x9f, 0xf1, 0x04, 0x9a, 0xff, 0x29, 0x0a,
    0x87, 0xd2, 0xbb, 0xb6, 0x45, 0x40, 0xb4, 0x27, 0xf8, 0xab, 0xe5, 0x15, 0xdd, 0xf5, 0x09, 0xde, 0x52, 0x1c, 0x25,
    0x78, 0xec, 0xb6, 0x5f, 0xce, 0xb2, 0x42, 0x48, 0xbf, 0x96, 0x83, 0x98, 0xfb, 0x32, 0xf5, 0xeb, 0x89, 0xb9, 0xea,
    0x1e, 0x08, 0x57, 0x06, 0xd0, 0x52, 0x24, 0xad, 0xa8, 0xea, 0x25, 0xfa, 0x2a, 0xe5, 0x88, 0x08, 0x50, 0x47, 0xd2,
    0xa5, 0x49, 0xf4, 0x47, 0x10, 0xbf, 0xf9, 0x00, 0x4a, 0x62, 0x6f, 0x42, 0x19, 0x22, 0xf3, 0x92, 0xc8, 0xe5, 0x4b,
    0xa2, 0x39, 0xe3, 0x95, 0x6b, 0xb2, 0x69, 0x90, 0xdd, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01, 0x00, 0x2f,
    0x70, 0x62, 0x81, 0xac, 0xa7, 0x27, 0xe2, 0x91, 0x14, 0x46, 0xa4, 0xdb, 0x2e, 0xde, 0x4a, 0x87, 0x4c, 0x5e, 0x0a,
    0xa6, 0x5b, 0x14, 0xc5, 0x10, 0x1f, 0xd6, 0x18, 0xdd, 0x51, 0xb6, 0xbf, 0x69, 0xea, 0xfc, 0x95, 0x85, 0x6f, 0xa0,
    0xa5, 0x47, 0x10, 0x56, 0x29, 0x86, 0x59, 0xbb, 0x33, 0x10, 0x34, 0xf0, 0x9e, 0x79, 0x83, 0x79, 0x2f, 0x92, 0x7b,
    0x2f, 0xd1, 0xc7, 0x49, 0x7d, 0xc6, 0x2b, 0xd4, 0x52, 0x6b, 0xf8, 0x6f, 0xaa, 0x54, 0x0d, 0x9c, 0xae, 0xef, 0x3f,
    0x0e, 0x85, 0x39, 0x30, 0x58, 0xab, 0x3d, 0x7b, 0xdd, 0x6e, 0xda, 0x22, 0xf3, 0x4f, 0x14, 0x59, 0x1d, 0x51, 0x69,
    0x7d, 0x5a, 0xe3, 0xab, 0x42, 0xdd, 0x4b, 0xba, 0x3c, 0x40, 0xaf, 0xe9, 0xe1, 0x72, 0x4a, 0xac, 0xab, 0x1d, 0xfb,
    0xb4, 0x78, 0x12, 0x18, 0x70, 0x1d, 0xe2, 0x3a, 0x1d, 0x40, 0xad, 0x17, 0xb3, 0xb5, 0x12, 0x95, 0x23, 0x1a, 0xb6,
    0x42, 0xaf, 0x0b, 0xf4, 0xd3, 0xa4, 0xff, 0xae, 0xc9, 0x59, 0x28, 0x79, 0xb0, 0x23, 0x93, 0x46, 0xe2, 0x81, 0xd9,
    0x7b, 0x4c, 0x27, 0x89, 0x3e, 0x5d, 0x65, 0x59, 0xe2, 0xef, 0xda, 0xf0, 0xa3, 0x4d, 0xd0, 0x26, 0x4a, 0x53, 0x45,
    0x7c, 0x25, 0xe9, 0x09, 0xeb, 0x7d, 0x92, 0xe6, 0x49, 0xf8, 0xc7, 0x0e, 0x73, 0x88, 0x4e, 0x53, 0xd8, 0x7f, 0xed,
    0xd9, 0x60, 0x3b, 0x70, 0xa3, 0xc1, 0xbb, 0xb4, 0x6b, 0x9b, 0xa9, 0xe2, 0xed, 0x55, 0x3a, 0xf6, 0xc1, 0xb1, 0x33,
    0x57, 0x90, 0xc3, 0xda, 0xf9, 0x95, 0x00, 0x3e, 0xe4, 0x66, 0xa6, 0x1d, 0xff, 0x94, 0x22, 0xe6, 0xb8, 0xe1, 0xdc,
    0xb2, 0xfa, 0x56, 0x6b, 0xb3, 0x9b, 0x9c, 0xf5, 0x9d, 0x78, 0xe6, 0x14, 0x62, 0x5b, 0x95, 0x95, 0xc6, 0xc7, 0x9e,
    0x91, 0xe1, 0x24, 0xea, 0x9c, 0xcd, 0x12, 0x79, 0x02, 0x81, 0x81, 0x00, 0xf5, 0x6b, 0x67, 0x23, 0x8a, 0x5b, 0x4c,
    0x35, 0xd2, 0xa0, 0x1b, 0x77, 0xb1, 0xb9, 0xd8, 0x81, 0xaf, 0x64, 0xcd, 0x17, 0xb6, 0xa1, 0x23, 0xe6, 0xa3, 0x9c,
    0x2e, 0x85, 0x46, 0x85, 0x02, 0xd3, 0x8e, 0x3d, 0x93, 0xa9, 0x41, 0x88, 0x7d, 0xd6, 0x7c, 0x10, 0x4b, 0x2a, 0xd5,
    0x99, 0x27, 0x63, 0x58, 0xe0, 0x47, 0xf8, 0x5b, 0x7b, 0xef, 0x01, 0x27, 0xb8, 0xa3, 0x09, 0x89, 0xc3, 0xd7, 0x19,
    0x18, 0x13, 0xd0, 0xf0, 0x52, 0x8f, 0xef, 0x49, 0x25, 0xb8, 0x26, 0xbc, 0xd4, 0x82, 0x51, 0x8f, 0xf2, 0xaa, 0xe1,
    0x6a, 0xbf, 0x58, 0x13, 0x2d, 0x73, 0xcf, 0x9b, 0xee, 0xd6, 0x57, 0x45, 0xe7, 0xf3, 0x4b, 0x33, 0x8f, 0xf9, 0x76,
    0xc5, 0x60, 0x14, 0x09, 0xdd, 0xcf, 0x93, 0x3e, 0xd2, 0x0e, 0x37, 0x7f, 0x53, 0x2e, 0xeb, 0xe5, 0xc9, 0xac, 0x89,
    0x7a, 0x48, 0x56, 0xb6, 0x12, 0x18, 0x75, 0x02, 0x81, 0x81, 0x00, 0xea, 0x61, 0x0b, 0x35, 0x6a, 0x7a, 0x6a, 0xfb,
    0xcd, 0x9f, 0x13, 0x55, 0x2f, 0xf3, 0xd6, 0xa3, 0x87, 0x52, 0xc4, 0xc8, 0x12, 0x3c, 0xde, 0x05, 0xb6, 0xf5, 0x4b,
    0x36, 0xbb, 0xc6, 0xaf, 0x55, 0xa5, 0xcf, 0x0c, 0x09, 0x22, 0xa3, 0xb4, 0x49, 0x64, 0x6a, 0xc6, 0xf6, 0x2b, 0x20,
    0x7d, 0xe4, 0x5a, 0x13, 0x01, 0x06, 0x34, 0x5e, 0xdd, 0x4e, 0x45, 0x11, 0x5d, 0xfd, 0x49, 0xb7, 0x69, 0x8c, 0x7f,
    0x4b, 0xe3, 0x21, 0x5d, 0x59, 0x2f, 0xa2, 0x69, 0x66, 0x6e, 0x8f, 0x85, 0x56, 0x25, 0x06, 0xa2, 0x5d, 0x98, 0xf9,
    0x23, 0x9f, 0x92, 0x6b, 0xee, 0x84, 0x7c, 0xce, 0x50, 0xa3, 0x9a, 0xa0, 0x9f, 0xa7, 0x63, 0x1c, 0xb0, 0xd9, 0xdd,
    0xbe, 0x2f, 0xa4, 0x05, 0x14, 0x6e, 0x83, 0x4e, 0xd6, 0xbb, 0x08, 0x4c, 0x53, 0x3e, 0x06, 0xde, 0x58, 0x4a, 0xe9,
    0xbb, 0x93, 0xc0, 0xef, 0x49, 0xc9, 0x02, 0x81, 0x80, 0x3e, 0x13, 0xa1, 0xae, 0x02, 0xb4, 0x1f, 0x2d, 0xca, 0x0e,
    0x07, 0x84, 0x9a, 0x26, 0xd9, 0x15, 0xcc, 0x88, 0xa1, 0xbb, 0xea, 0xcd, 0x0d, 0xa8, 0xac, 0x1f, 0xb8, 0x40, 0xab,
    0xda, 0xbf, 0x21, 0x45, 0xec, 0x5b, 0x6a, 0x47, 0x92, 0x3f, 0xca, 0x3d, 0xed, 0x5d, 0x26, 0x03, 0x8b, 0x4e, 0xc4,
    0x39, 0x59, 0xd9, 0xba, 0x7f, 0x61, 0x74, 0xce, 0x04, 0xff, 0x15, 0xf6, 0x36, 0xab, 0x9b, 0xbf, 0xd4, 0x30, 0x46,
    0xfc, 0x52, 0xd5, 0xe7, 0x7f, 0xc8, 0x13, 0xb1, 0x70, 0xb8, 0x0c, 0x12, 0x97, 0x67, 0x99, 0x43, 0x95, 0x5d, 0xba,
    0xe8, 0x76, 0xe9, 0xc1, 0x4c, 0xbe, 0xf7, 0xe6, 0x71, 0x5f, 0x3f, 0x51, 0xf9, 0x43, 0xe4, 0xa4, 0xdf, 0x3d, 0xf3,
    0x33, 0x9f, 0xb0, 0x7e, 0x9d, 0x38, 0x42, 0xb2, 0x54, 0xf9, 0x74, 0x77, 0xe4, 0xd2, 0xc3, 0x5a, 0xae, 0xdc, 0x97,
    0x5a, 0x4c, 0x6f, 0x75, 0x02, 0x81, 0x80, 0x5b, 0xda, 0x74, 0x5e, 0x16, 0xc0, 0xab, 0x34, 0xcb, 0xbc, 0xd0, 0x02,
    0xce, 0xac, 0x2d, 0x2e, 0x21, 0x56, 0x9a, 0xb0, 0x1e, 0x15, 0xa4, 0x9d, 0x70, 0xba, 0x69, 0x23, 0xa6, 0x2b, 0x93,
    0x83, 0x69, 0x5b, 0xdf, 0x47, 0xa5, 0x3f, 0xaa, 0xe4, 0x28, 0x6a, 0x80, 0x56, 0xf1, 0x47, 0xe6, 0x8e, 0x9b, 0x8e,
    0x5f, 0x14, 0x63, 0x69, 0xda, 0x29, 0x56, 0x80, 0x1b, 0xe9, 0xab, 0xfe, 0x29, 0x6b, 0x5a, 0x68, 0x0f, 0x37, 0x80,
    0x31, 0xf7, 0xad, 0x1a, 0xc9, 0x7e, 0x02, 0xd9, 0x2a, 0x8d, 0x90, 0x30, 0x09, 0xa6, 0x6d, 0xdd, 0x3c, 0x28, 0x52,
    0x0c, 0x43, 0xf7, 0xf5, 0x93, 0x3c, 0xca, 0xd8, 0xb0, 0x39, 0x15, 0x6a, 0xa5, 0x14, 0x7d, 0x06, 0x8f, 0xfd, 0x23,
    0xd0, 0x82, 0x0f, 0x0b, 0xd2, 0xb3, 0xb1, 0xe8, 0xd7, 0xa6, 0xb3, 0x62, 0x68, 0x0f, 0xd3, 0xd2, 0x23, 0x71, 0xb5,
    0x55, 0xa1, 0x02, 0x81, 0x80, 0x35, 0x31, 0xbc, 0x4b, 0x10, 0x3d, 0x32, 0x08, 0x64, 0x06, 0xa4, 0xf3, 0x8e, 0x5b,
    0xf1, 0xa5, 0x83, 0xd5, 0xba, 0x78, 0xeb, 0x0a, 0xc0, 0xe8, 0x24, 0x9d, 0x71, 0x1e, 0xaa, 0x66, 0x89, 0x2a, 0x67,
    0xb0, 0x0b, 0x86, 0xfc, 0x89, 0x79, 0xf7, 0x49, 0x9d, 0xa8, 0x99, 0xfd, 0x29, 0x97, 0x62, 0x21, 0x9d, 0xc5, 0xc8,
    0xab, 0x4f, 0xe0, 0xa4, 0x62, 0x13, 0xce, 0x64, 0x87, 0x3c, 0xca, 0xcc, 0x21, 0xfe, 0x81, 0xda, 0x1f, 0xfe, 0x78,
    0xe0, 0x65, 0x31, 0x73, 0xe0, 0xe7, 0x0f, 0xeb, 0xb1, 0x72, 0xe2, 0xb9, 0xbc, 0xb3, 0x3a, 0x26, 0x8b, 0xcf, 0x66,
    0x8f, 0xe9, 0xbb, 0x7e, 0x3b, 0x4a, 0xf1, 0xfb, 0x37, 0x29, 0xde, 0x78, 0x8e, 0x30, 0x99, 0x62, 0x3a, 0x7e, 0x89,
    0x46, 0xfa, 0x33, 0x70, 0x41, 0x2a, 0x85, 0x05, 0xfa, 0x83, 0x0f, 0xc3, 0xd2, 0xd3, 0x65, 0x47, 0x7e, 0x2b, 0x45,
];

const ORIGIN: &str = "https://app.example.com";
const RP_ID: &str = "example.com";
const NOW: i64 = 1_796_900_000;

enum VirtualKey {
    Es256(EcdsaKeyPair),
    Es384(EcdsaKeyPair),
    EdDsa(Ed25519KeyPair),
    Rs256(RsaKeyPair),
}

struct VirtualAuthenticator {
    cred_id: Vec<u8>,
    key: VirtualKey,
    sign_count: u32,
    rp_id: String,
    origin: String,
}

impl VirtualAuthenticator {
    fn new(alg: CoseAlgorithm, cred_id: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let key = match alg {
            CoseAlgorithm::Es256 => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
                VirtualKey::Es256(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap(),
                )
            }
            CoseAlgorithm::Es384 => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
                VirtualKey::Es384(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap(),
                )
            }
            CoseAlgorithm::EdDsa => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
                VirtualKey::EdDsa(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
            }
            CoseAlgorithm::Rs256 => VirtualKey::Rs256(RsaKeyPair::from_pkcs8(TEST_RSA_2048_PKCS8_DER).unwrap()),
            _ => panic!("unsupported virtual generator algorithm: {alg}"),
        };
        Self { cred_id: cred_id.to_vec(), key, sign_count: 0, rp_id: RP_ID.to_owned(), origin: ORIGIN.to_owned() }
    }

    fn cred_id_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.cred_id)
    }

    fn cose_public_key_cbor(&self) -> Vec<u8> {
        let map = match &self.key {
            VirtualKey::Es256(kp) => {
                let pub_bytes = kp.public_key().as_ref();
                assert_eq!(pub_bytes.len(), 65);
                assert_eq!(pub_bytes[0], 0x04);
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
                    (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes[1..33].to_vec())),
                    (CborValue::Integer((-3).into()), CborValue::Bytes(pub_bytes[33..65].to_vec())),
                ])
            }
            VirtualKey::Es384(kp) => {
                let pub_bytes = kp.public_key().as_ref();
                assert_eq!(pub_bytes.len(), 97);
                assert_eq!(pub_bytes[0], 0x04);
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-35).into())),
                    (CborValue::Integer((-1).into()), CborValue::Integer(2.into())),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes[1..49].to_vec())),
                    (CborValue::Integer((-3).into()), CborValue::Bytes(pub_bytes[49..97].to_vec())),
                ])
            }
            VirtualKey::EdDsa(kp) => {
                let pub_bytes = kp.public_key().as_ref();
                assert_eq!(pub_bytes.len(), 32);
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
                    (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes.to_vec())),
                ])
            }
            VirtualKey::Rs256(kp) => {
                let comps = RsaPubKeyComponents::<Vec<u8>>::from(kp.public());
                CborValue::Map(vec![
                    (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
                    (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
                    (CborValue::Integer((-1).into()), CborValue::Bytes(comps.n)),
                    (CborValue::Integer((-2).into()), CborValue::Bytes(comps.e)),
                ])
            }
        };
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        out
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.key {
            VirtualKey::Es256(kp) | VirtualKey::Es384(kp) => kp.sign(&rng, message).unwrap().as_ref().to_vec(),
            VirtualKey::EdDsa(kp) => kp.sign(message).as_ref().to_vec(),
            VirtualKey::Rs256(kp) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig).unwrap();
                sig
            }
        }
    }

    fn build_registration_auth_data(&self, flags: u8, extensions_cbor: Option<&[u8]>) -> Vec<u8> {
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let cose_cbor = self.cose_public_key_cbor();
        let cred_len = u16::try_from(self.cred_id.len()).unwrap();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0xAAu8; 16]); // AAGUID
        auth_data.extend_from_slice(&cred_len.to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_cbor);
        if let Some(ext) = extensions_cbor {
            auth_data.extend_from_slice(ext);
        }
        auth_data
    }

    fn create_registration_response(
        &self,
        challenge_b64: &str,
        flags: u8,
        extensions_cbor: Option<&[u8]>,
        cross_origin: Option<bool>,
        transports: Vec<String>,
    ) -> RegistrationCredentialResponse {
        let client_data_json = build_client_data_json("webauthn.create", challenge_b64, &self.origin, cross_origin);
        let auth_data = self.build_registration_auth_data(flags, extensions_cbor);
        let att_obj = build_attestation_object(&auth_data);
        let id = self.cred_id_b64();
        RegistrationCredentialResponse::new(
            id.clone(),
            AuthenticatorAttestationResponse::new(
                URL_SAFE_NO_PAD.encode(client_data_json),
                URL_SAFE_NO_PAD.encode(att_obj),
                transports,
            ),
        )
        .with_raw_id(id)
    }

    fn create_assertion_response(
        &self,
        challenge_b64: &str,
        flags: u8,
        sign_count: u32,
        user_handle: Option<&str>,
        extensions_cbor: Option<&[u8]>,
        cross_origin: Option<bool>,
    ) -> AuthenticationCredentialResponse {
        let client_data_json = build_client_data_json("webauthn.get", challenge_b64, &self.origin, cross_origin);
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        if let Some(ext) = extensions_cbor {
            auth_data.extend_from_slice(ext);
        }

        let cd_hash = Sha256::digest(&client_data_json);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&cd_hash);
        let sig = self.sign(&signed_msg);

        let id = self.cred_id_b64();
        AuthenticationCredentialResponse::new(
            id.clone(),
            AuthenticatorAssertionResponse::new(
                URL_SAFE_NO_PAD.encode(&client_data_json),
                URL_SAFE_NO_PAD.encode(&auth_data),
                URL_SAFE_NO_PAD.encode(&sig),
                user_handle.map(|uid| URL_SAFE_NO_PAD.encode(uid.as_bytes())),
            ),
        )
        .with_raw_id(id)
    }
}

fn build_client_data_json(ceremony: &str, challenge: &str, origin: &str, cross_origin: Option<bool>) -> Vec<u8> {
    let mut obj = serde_json::json!({
        "type": ceremony,
        "challenge": challenge,
        "origin": origin,
        "other_keys_can_be_added_here": "do not compare clientDataJSON against a template"
    });
    if let Some(co) = cross_origin {
        obj["crossOrigin"] = serde_json::Value::Bool(co);
    }
    serde_json::to_vec(&obj).unwrap()
}

fn build_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let map = CborValue::Map(vec![
        (CborValue::Text("fmt".to_owned()), CborValue::Text("none".to_owned())),
        (CborValue::Text("attStmt".to_owned()), CborValue::Map(Vec::new())),
        (CborValue::Text("authData".to_owned()), CborValue::Bytes(auth_data.to_vec())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).unwrap();
    out
}

fn default_provider() -> WebAuthnProvider {
    let cfg = WebAuthnConfig::new(RP_ID, "Unbatch Demo", vec![ORIGIN.to_owned()]);
    WebAuthnProvider::new(cfg).unwrap()
}

#[tokio::test]
async fn full_registration_and_authentication_roundtrips_for_es256_es384_and_eddsa() {
    let provider = default_provider();
    let store = MemoryWebAuthnStore::new();

    for (idx, alg) in [CoseAlgorithm::Es256, CoseAlgorithm::Es384, CoseAlgorithm::EdDsa].into_iter().enumerate() {
        let user_id = format!("user-{idx}");
        let cred_id = format!("cred-bytes-{idx}-{}", alg.as_str()).into_bytes();
        let mut auth = VirtualAuthenticator::new(alg, &cred_id);
        auth.sign_count = 1;

        let (reg_state, reg_opts) =
            provider.start_registration(&user_id, &format!("alice{idx}"), "Alice", &[], NOW).unwrap();
        assert_eq!(reg_opts.attestation, "none");
        assert_eq!(reg_opts.rp.id, RP_ID);
        assert_eq!(reg_opts.pub_key_cred_params.iter().map(|p| p.alg).collect::<Vec<_>>(), vec![-7, -8, -35, -257]);

        // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5d
        let reg_resp = auth.create_registration_response(
            &reg_state.challenge_b64,
            0x5d,
            None,
            Some(false),
            vec!["internal".to_owned(), "hybrid".to_owned()],
        );
        let record = provider.finish_registration(&reg_state, &reg_resp, Some(format!("Key {alg}")), NOW + 5).unwrap();
        assert_eq!(record.algorithm, alg);
        assert_eq!(record.user_id, user_id);
        assert_eq!(record.sign_count, 1);
        assert!(record.backup_eligible);
        assert!(record.backup_state);
        assert_eq!(record.transports, vec!["internal", "hybrid"]);
        assert!(format!("{record:?}").contains("cose_public_key_len"));

        store.create_credential(record.clone()).await.unwrap();

        // 1. Username-first authentication (sign_count 1 -> 2).
        let user_creds = store.list_for_user(&user_id).await.unwrap();
        let (auth_state, auth_opts) = provider.start_authentication(Some(&user_id), &user_creds, NOW + 10).unwrap();
        assert_eq!(auth_opts.allow_credentials.len(), 1);
        assert_eq!(auth_opts.allow_credentials[0].id, record.credential_id_b64);

        let assertion = auth.create_assertion_response(&auth_state.challenge_b64, 0x1d, 2, None, None, None);
        let outcome = provider.finish_authentication(&auth_state, &record, &assertion, NOW + 15).unwrap();
        let verified = outcome.into_verified().unwrap();
        assert_eq!(verified.user_id, user_id);
        assert_eq!(verified.new_sign_count, 2);
        assert!(verified.user_verified);
        assert!(verified.backup_eligible);
        assert!(verified.backup_state);

        assert!(store.update_sign_count(&record.credential_id_b64, 2, verified.backup_state, NOW + 15).await.unwrap());

        // 2. Discoverable / resident passkey authentication (allowCredentials empty, userHandle present, sign_count 2 -> 3).
        let updated_cred = store.find_by_credential_id(&record.credential_id_b64).await.unwrap().unwrap();
        assert_eq!(updated_cred.sign_count, 2);

        let (disc_state, disc_opts) = provider.start_authentication(None, &[], NOW + 20).unwrap();
        assert_eq!(disc_opts.allow_credentials.len(), 0);
        assert!(disc_state.user_id.is_none());

        let disc_assertion =
            auth.create_assertion_response(&disc_state.challenge_b64, 0x1d, 3, Some(&user_id), None, Some(false));
        let disc_verified = provider
            .finish_authentication(&disc_state, &updated_cred, &disc_assertion, NOW + 25)
            .unwrap()
            .into_verified()
            .unwrap();
        assert_eq!(disc_verified.user_id, user_id);
        assert_eq!(disc_verified.new_sign_count, 3);
    }
}

#[test]
fn rs256_full_registration_verified_assertion_and_edge_case_rejections() {
    let provider = default_provider();
    let auth = VirtualAuthenticator::new(CoseAlgorithm::Rs256, b"rsa-cred-id-01");

    // 1. Full RS256 registration roundtrip using a real 2048-bit RSA keypair.
    let (reg_state, _) = provider.start_registration("u-rsa", "rsa_user", "RSA User", &[], NOW).unwrap();
    let reg_resp = auth.create_registration_response(&reg_state.challenge_b64, 0x41, None, None, vec!["usb".into()]);
    let record = provider.finish_registration(&reg_state, &reg_resp, Some("RSA Key".into()), NOW + 1).unwrap();
    assert_eq!(record.algorithm, CoseAlgorithm::Rs256);

    // 2. Positive RS256 cryptographic assertion verification MUST succeed!
    let (auth_state, _) = provider.start_authentication(Some("u-rsa"), std::slice::from_ref(&record), NOW + 2).unwrap();
    let valid_assertion = auth.create_assertion_response(&auth_state.challenge_b64, 0x01, 1, None, None, None);
    let verified = provider
        .finish_authentication(&auth_state, &record, &valid_assertion, NOW + 3)
        .unwrap()
        .into_verified()
        .unwrap();
    assert_eq!(verified.user_id, "u-rsa");
    assert_eq!(verified.new_sign_count, 1);

    // 3. Tampered RS256 signature MUST be rejected.
    let mut bad_assertion = auth.create_assertion_response(&auth_state.challenge_b64, 0x01, 2, None, None, None);
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(&bad_assertion.response.signature).unwrap();
    sig_bytes[0] ^= 0x80;
    bad_assertion.response.signature = URL_SAFE_NO_PAD.encode(&sig_bytes);
    let err = provider.finish_authentication(&auth_state, &record, &bad_assertion, NOW + 4).unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));

    // 4. Leading-zero modulus smuggling ([0x00; 256] || [0x01]) and oversized e ((1u64 << 33) + 1) rejected on registration.
    let rp_hash = Sha256::digest(RP_ID.as_bytes());
    let cd = build_client_data_json("webauthn.create", &reg_state.challenge_b64, ORIGIN, None);
    let cd_b64 = URL_SAFE_NO_PAD.encode(cd);

    let mut smuggled_n = vec![0x00u8; 256];
    smuggled_n.push(0x01);
    let valid_n = {
        let mut v = vec![0xA5u8; 256];
        v[255] |= 1;
        v
    };
    let oversized_e = ((1u64 << 33) + 1).to_be_bytes()[3..].to_vec();

    for (n_bytes, e_bytes) in [(smuggled_n, vec![0x01, 0x00, 0x01]), (valid_n, oversized_e)] {
        let mut cose_cbor = Vec::new();
        let cose_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(3.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-257).into())),
            (CborValue::Integer((-1).into()), CborValue::Bytes(n_bytes)),
            (CborValue::Integer((-2).into()), CborValue::Bytes(e_bytes)),
        ]);
        ciborium::into_writer(&cose_map, &mut cose_cbor).unwrap();

        let cred_id = b"bad-rsa-cred";
        let mut ad = Vec::new();
        ad.extend_from_slice(&rp_hash);
        ad.push(0x41);
        ad.extend_from_slice(&0u32.to_be_bytes());
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        ad.extend_from_slice(cred_id);
        ad.extend_from_slice(&cose_cbor);

        let att_obj = build_attestation_object(&ad);
        let resp = RegistrationCredentialResponse::new(
            URL_SAFE_NO_PAD.encode(cred_id),
            AuthenticatorAttestationResponse::new(cd_b64.clone(), URL_SAFE_NO_PAD.encode(att_obj), vec![]),
        );
        assert!(matches!(
            provider.finish_registration(&reg_state, &resp, None, NOW + 1),
            Err(AuthError::InvalidCredentials)
        ));
    }
}

#[test]
fn sign_count_clone_detection_and_zero_counter_passkeys() {
    let provider = default_provider();
    let mut auth = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-clone-test");
    auth.sign_count = 5;

    let (reg_state, _) = provider.start_registration("u-clone", "bob", "Bob", &[], NOW).unwrap();
    let reg_resp = auth.create_registration_response(&reg_state.challenge_b64, 0x41, None, None, vec![]);
    let record = provider.finish_registration(&reg_state, &reg_resp, None, NOW + 1).unwrap();
    assert_eq!(record.sign_count, 5);

    // 1. Same sign_count (5 -> 5) triggers ClonedAuthenticator.
    let (state1, _) = provider.start_authentication(Some("u-clone"), std::slice::from_ref(&record), NOW + 2).unwrap();
    let assert_same = auth.create_assertion_response(&state1.challenge_b64, 0x01, 5, None, None, None);
    let out1 = provider.finish_authentication(&state1, &record, &assert_same, NOW + 3).unwrap();
    assert!(out1.is_cloned());
    assert_eq!(
        out1,
        AssertionOutcome::ClonedAuthenticator {
            credential_id_b64: record.credential_id_b64.clone(),
            user_id: "u-clone".to_owned(),
            stored_sign_count: 5,
            presented_sign_count: 5,
        }
    );
    assert!(matches!(out1.into_verified(), Err(AuthError::InvalidCredentials)));

    // 2. Rollback sign_count (5 -> 4 and 5 -> 0) triggers ClonedAuthenticator.
    for rolled_back in [4u32, 0u32] {
        let (st, _) = provider.start_authentication(Some("u-clone"), std::slice::from_ref(&record), NOW + 4).unwrap();
        let resp = auth.create_assertion_response(&st.challenge_b64, 0x01, rolled_back, None, None, None);
        let out = provider.finish_authentication(&st, &record, &resp, NOW + 5).unwrap();
        assert!(matches!(
            out,
            AssertionOutcome::ClonedAuthenticator { stored_sign_count: 5, presented_sign_count, .. }
            if presented_sign_count == rolled_back
        ));
    }

    // 3. Invalid signature with sign_count=0 must return Err(InvalidCredentials), NOT ClonedAuthenticator!
    let (st_tamper, _) =
        provider.start_authentication(Some("u-clone"), std::slice::from_ref(&record), NOW + 6).unwrap();
    let mut bad_sig_resp = auth.create_assertion_response(&st_tamper.challenge_b64, 0x01, 0, None, None, None);
    bad_sig_resp.response.signature = URL_SAFE_NO_PAD.encode(vec![0xFFu8; 64]);
    let err = provider.finish_authentication(&st_tamper, &record, &bad_sig_resp, NOW + 7).unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));

    // 4. Synced / counterless passkeys: 0 -> 0 MUST be allowed!
    let mut synced_auth = VirtualAuthenticator::new(CoseAlgorithm::EdDsa, b"cred-synced-zero");
    synced_auth.sign_count = 0;
    let (s_reg, _) = provider.start_registration("u-sync", "carol", "Carol", &[], NOW).unwrap();
    let s_reg_resp = synced_auth.create_registration_response(&s_reg.challenge_b64, 0x59, None, None, vec![]);
    let synced_cred = provider.finish_registration(&s_reg, &s_reg_resp, None, NOW + 1).unwrap();
    assert_eq!(synced_cred.sign_count, 0);

    let (s_auth, _) =
        provider.start_authentication(Some("u-sync"), std::slice::from_ref(&synced_cred), NOW + 2).unwrap();
    let s_assert = synced_auth.create_assertion_response(&s_auth.challenge_b64, 0x19, 0, None, None, None);
    let verified_zero =
        provider.finish_authentication(&s_auth, &synced_cred, &s_assert, NOW + 3).unwrap().into_verified().unwrap();
    assert_eq!(verified_zero.new_sign_count, 0);
}

#[test]
fn security_rejections_origin_cross_origin_rpid_flags_tamper_and_expiry() {
    let strict_cfg = WebAuthnConfig::new(RP_ID, "Strict App", vec![ORIGIN.to_owned()])
        .with_require_user_verification(true)
        .with_allow_discoverable_login(false);
    let provider = WebAuthnProvider::new(strict_cfg).unwrap();

    // Discoverable login rejected when disabled.
    assert!(matches!(provider.start_authentication(None, &[], NOW), Err(AuthError::Forbidden(_))));

    let (reg_state, _) = provider.start_registration("u-sec", "dave", "Dave", &[], NOW).unwrap();
    let auth = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-strict");

    // 1. Bad origin rejected on registration.
    let mut evil_origin_auth = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-strict");
    evil_origin_auth.origin = "https://evil.example.com".to_owned();
    let bad_origin_reg =
        evil_origin_auth.create_registration_response(&reg_state.challenge_b64, 0x45, None, None, vec![]);
    assert!(provider.finish_registration(&reg_state, &bad_origin_reg, None, NOW + 1).is_err());

    // 2. crossOrigin: true rejected on registration.
    let cross_reg = auth.create_registration_response(&reg_state.challenge_b64, 0x45, None, Some(true), vec![]);
    assert!(provider.finish_registration(&reg_state, &cross_reg, None, NOW + 1).is_err());

    // 3. Wrong rpIdHash rejected on registration.
    let mut wrong_rp_auth = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-strict");
    wrong_rp_auth.rp_id = "other.com".to_owned();
    let bad_rp_reg = wrong_rp_auth.create_registration_response(&reg_state.challenge_b64, 0x45, None, None, vec![]);
    assert!(provider.finish_registration(&reg_state, &bad_rp_reg, None, NOW + 1).is_err());

    // 4. Missing UP flag (0x44 = AT | UV without UP) rejected.
    let missing_presence_reg = auth.create_registration_response(&reg_state.challenge_b64, 0x44, None, None, vec![]);
    assert!(provider.finish_registration(&reg_state, &missing_presence_reg, None, NOW + 1).is_err());

    // 5. Missing UV flag (0x41 = AT | UP without UV) rejected because require_user_verification = true.
    let missing_verification_reg =
        auth.create_registration_response(&reg_state.challenge_b64, 0x41, None, None, vec![]);
    assert!(provider.finish_registration(&reg_state, &missing_verification_reg, None, NOW + 1).is_err());

    // 6. Invalid L3 backup flag combo (BS=1, BE=0 => 0x55) rejected.
    let bad_bs_reg = auth.create_registration_response(&reg_state.challenge_b64, 0x55, None, None, vec![]);
    assert!(provider.finish_registration(&reg_state, &bad_bs_reg, None, NOW + 1).is_err());

    // 7. Expired registration challenge rejected.
    let valid_reg = auth.create_registration_response(&reg_state.challenge_b64, 0x45, None, None, vec![]);
    assert!(matches!(
        provider.finish_registration(&reg_state, &valid_reg, None, reg_state.expires_at),
        Err(AuthError::InvalidChallenge)
    ));

    // Complete valid registration with UP | UV | AT (0x45).
    let cred = provider.finish_registration(&reg_state, &valid_reg, None, NOW + 1).unwrap();

    // Now test authentication rejections!
    let (auth_state, _) = provider.start_authentication(Some("u-sec"), std::slice::from_ref(&cred), NOW + 2).unwrap();

    // 8. Missing UV flag on assertion (0x01) rejected when require_user_verification = true.
    let missing_verification_assert =
        auth.create_assertion_response(&auth_state.challenge_b64, 0x01, 1, None, None, None);
    assert!(provider.finish_authentication(&auth_state, &cred, &missing_verification_assert, NOW + 3).is_err());

    // 9. Missing UP flag on assertion (0x04) rejected.
    let missing_presence_assert = auth.create_assertion_response(&auth_state.challenge_b64, 0x04, 1, None, None, None);
    assert!(provider.finish_authentication(&auth_state, &cred, &missing_presence_assert, NOW + 3).is_err());

    // 10. crossOrigin: true on assertion rejected.
    let cross_assert = auth.create_assertion_response(&auth_state.challenge_b64, 0x05, 1, None, None, Some(true));
    assert!(provider.finish_authentication(&auth_state, &cred, &cross_assert, NOW + 3).is_err());

    // 11. Tampered signature rejected.
    let mut tamper_sig = auth.create_assertion_response(&auth_state.challenge_b64, 0x05, 1, None, None, None);
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(&tamper_sig.response.signature).unwrap();
    sig_bytes[0] ^= 0x01;
    tamper_sig.response.signature = URL_SAFE_NO_PAD.encode(&sig_bytes);
    assert!(provider.finish_authentication(&auth_state, &cred, &tamper_sig, NOW + 3).is_err());

    // 12. Tampered clientDataJSON after signing rejected.
    let mut tamper_cd = auth.create_assertion_response(&auth_state.challenge_b64, 0x05, 1, None, None, None);
    let mut cd_bytes = URL_SAFE_NO_PAD.decode(&tamper_cd.response.client_data_json).unwrap();
    cd_bytes.push(b' ');
    tamper_cd.response.client_data_json = URL_SAFE_NO_PAD.encode(&cd_bytes);
    assert!(provider.finish_authentication(&auth_state, &cred, &tamper_cd, NOW + 3).is_err());

    // 13. Mismatched userHandle rejected.
    let wrong_uh = auth.create_assertion_response(&auth_state.challenge_b64, 0x05, 1, Some("other-user"), None, None);
    assert!(provider.finish_authentication(&auth_state, &cred, &wrong_uh, NOW + 3).is_err());

    // 14. Expired authentication challenge rejected.
    let ok_assert = auth.create_assertion_response(&auth_state.challenge_b64, 0x05, 1, Some("u-sec"), None, None);
    assert!(matches!(
        provider.finish_authentication(&auth_state, &cred, &ok_assert, auth_state.expires_at),
        Err(AuthError::InvalidChallenge)
    ));

    // 15. Wrong challenge value rejected with InvalidChallenge.
    let wrong_chal = auth.create_assertion_response("different-challenge", 0x05, 1, None, None, None);
    assert!(matches!(
        provider.finish_authentication(&auth_state, &cred, &wrong_chal, NOW + 3),
        Err(AuthError::InvalidChallenge)
    ));

    // 16. Valid assertion succeeds!
    assert!(provider.finish_authentication(&auth_state, &cred, &ok_assert, NOW + 3).unwrap().into_verified().is_ok());
}

#[test]
fn extensions_flag_and_malformed_truncated_cbor_anti_dos() {
    let provider = default_provider();
    let auth = VirtualAuthenticator::new(CoseAlgorithm::EdDsa, b"cred-ext");

    // Valid CBOR extension map with ED flag (0x80) accepted in both registration and assertion.
    let mut ext_cbor = Vec::new();
    ciborium::into_writer(
        &CborValue::Map(vec![(CborValue::Text("credProps".to_owned()), CborValue::Bool(true))]),
        &mut ext_cbor,
    )
    .unwrap();

    let (reg_state, _) = provider.start_registration("u-ext", "eve", "Eve", &[], NOW).unwrap();
    let reg_with_ext = auth.create_registration_response(&reg_state.challenge_b64, 0xc1, Some(&ext_cbor), None, vec![]);
    let cred = provider.finish_registration(&reg_state, &reg_with_ext, None, NOW + 1).unwrap();

    let (auth_state, _) = provider.start_authentication(Some("u-ext"), std::slice::from_ref(&cred), NOW + 2).unwrap();
    let assert_with_ext =
        auth.create_assertion_response(&auth_state.challenge_b64, 0x81, 1, None, Some(&ext_cbor), None);
    assert!(
        provider.finish_authentication(&auth_state, &cred, &assert_with_ext, NOW + 3).unwrap().into_verified().is_ok()
    );

    // Trailing garbage after COSE key when ED=0 MUST be rejected!
    let trailing_garbage =
        auth.create_registration_response(&reg_state.challenge_b64, 0x41, Some(&[0x00]), None, vec![]);
    assert!(provider.finish_registration(&reg_state, &trailing_garbage, None, NOW + 1).is_err());

    // Trailing garbage in assertion authData when ED=0 MUST be rejected!
    let assert_garbage = auth.create_assertion_response(&auth_state.challenge_b64, 0x01, 2, None, Some(&[0x42]), None);
    assert!(provider.finish_authentication(&auth_state, &cred, &assert_garbage, NOW + 4).is_err());

    // Truncated authData variations (0, 10, 36, 54, 55 bytes) MUST return Err without panicking.
    let cd_b64 =
        URL_SAFE_NO_PAD.encode(build_client_data_json("webauthn.create", &reg_state.challenge_b64, ORIGIN, None));
    for truncated_len in [0usize, 10, 36, 54, 55] {
        let mut raw_ad = auth.build_registration_auth_data(0x41, None);
        raw_ad.truncate(truncated_len);
        let att_obj = build_attestation_object(&raw_ad);
        let resp = RegistrationCredentialResponse::new(
            auth.cred_id_b64(),
            AuthenticatorAttestationResponse::new(cd_b64.clone(), URL_SAFE_NO_PAD.encode(att_obj), vec![]),
        );
        assert!(provider.finish_registration(&reg_state, &resp, None, NOW + 1).is_err());
    }

    // CBOR nesting depth bomb (10,000 nested arrays) MUST be rejected cleanly without stack overflow.
    let cbor_bomb = vec![0x81u8; 10_000];
    let bomb_resp = RegistrationCredentialResponse::new(
        auth.cred_id_b64(),
        AuthenticatorAttestationResponse::new(cd_b64.clone(), URL_SAFE_NO_PAD.encode(&cbor_bomb), vec![]),
    );
    assert!(provider.finish_registration(&reg_state, &bomb_resp, None, NOW + 1).is_err());

    // Oversized payload (> MAX_PAYLOAD_BYTES) MUST be rejected.
    let huge = vec![0x00u8; MAX_PAYLOAD_BYTES + 128];
    let huge_resp = RegistrationCredentialResponse::new(
        auth.cred_id_b64(),
        AuthenticatorAttestationResponse::new(cd_b64, URL_SAFE_NO_PAD.encode(&huge), vec![]),
    );
    assert!(provider.finish_registration(&reg_state, &huge_resp, None, NOW + 1).is_err());
}

#[tokio::test]
async fn memory_store_global_uniqueness_atomic_monotonic_counter_and_ownership() {
    let provider = default_provider();
    let store = MemoryWebAuthnStore::new();

    let auth = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"unique-cred-1");
    let (reg_state, _) = provider.start_registration("u-1", "alice", "Alice", &[], NOW).unwrap();
    let reg_resp = auth.create_registration_response(&reg_state.challenge_b64, 0x41, None, None, vec![]);
    let cred = provider.finish_registration(&reg_state, &reg_resp, Some("Primary".to_owned()), NOW + 1).unwrap();

    store.create_credential(cred.clone()).await.unwrap();

    // Duplicate registration for same OR different user MUST fail!
    let mut dup_other_user = WebAuthnCredentialRecord::new(
        cred.credential_id_b64.clone(),
        "u-2",
        None,
        cred.cose_public_key_cbor.clone(),
        cred.algorithm,
        0,
        false,
        false,
        vec![],
        NOW + 2,
        None,
    );
    assert!(store.create_credential(dup_other_user.clone()).await.is_err());

    // Different credential for u-2 succeeds.
    dup_other_user.credential_id_b64 = URL_SAFE_NO_PAD.encode(b"unique-cred-2");
    store.create_credential(dup_other_user.clone()).await.unwrap();

    // Atomic sign_count monotonic updates: 0 -> 0 ok, 0 -> 5 ok, 5 -> 5 false, 5 -> 4 false, 5 -> 6 ok.
    assert!(store.update_sign_count(&cred.credential_id_b64, 0, false, NOW + 10).await.unwrap());
    assert!(store.update_sign_count(&cred.credential_id_b64, 5, false, NOW + 11).await.unwrap());
    assert!(!store.update_sign_count(&cred.credential_id_b64, 5, false, NOW + 12).await.unwrap());
    assert!(!store.update_sign_count(&cred.credential_id_b64, 4, false, NOW + 13).await.unwrap());
    assert!(store.update_sign_count(&cred.credential_id_b64, 6, true, NOW + 14).await.unwrap());

    let fetched = store.find_by_credential_id(&cred.credential_id_b64).await.unwrap().unwrap();
    assert_eq!(fetched.sign_count, 6);
    assert!(fetched.backup_state);
    assert_eq!(fetched.last_used_at, Some(NOW + 14));

    // Cross-user delete MUST return false and keep credential intact.
    assert!(!store.delete_credential("u-2", &cred.credential_id_b64).await.unwrap());
    assert!(store.find_by_credential_id(&cred.credential_id_b64).await.unwrap().is_some());

    // Owner delete succeeds.
    assert!(store.delete_credential("u-1", &cred.credential_id_b64).await.unwrap());
    assert!(store.find_by_credential_id(&cred.credential_id_b64).await.unwrap().is_none());

    // max_credentials_per_user enforced in start_registration.
    let capped = WebAuthnProvider::new(
        WebAuthnConfig::new(RP_ID, "Capped", vec![ORIGIN.to_owned()]).with_max_credentials_per_user(1),
    )
    .unwrap();
    assert!(matches!(
        capped.start_registration("u-1", "alice", "Alice", &["existing-id".to_owned()], NOW),
        Err(AuthError::Forbidden(_))
    ));
}

#[test]
fn credential_id_binding_cross_user_swap_wrong_type_and_top_origin_rejected() {
    let provider = default_provider();
    let auth_a = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-user-a");
    let auth_b = VirtualAuthenticator::new(CoseAlgorithm::EdDsa, b"cred-user-b");

    let (reg_a, _) = provider.start_registration("u-a", "alice", "Alice", &[], NOW).unwrap();
    let (reg_b, _) = provider.start_registration("u-b", "bob", "Bob", &[], NOW).unwrap();

    // Mismatched response.id vs authData.credentialId rejected.
    let mut bad_id_reg = auth_a.create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![]);
    bad_id_reg.id = URL_SAFE_NO_PAD.encode(b"different-cred-id");
    assert!(provider.finish_registration(&reg_a, &bad_id_reg, None, NOW + 1).is_err());

    // Mismatched rawId rejected.
    let bad_raw_id = auth_a
        .create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![])
        .with_raw_id(URL_SAFE_NO_PAD.encode(b"other-raw-id"));
    assert!(provider.finish_registration(&reg_a, &bad_raw_id, None, NOW + 1).is_err());

    // Wrong cred_type rejected.
    let bad_type_reg =
        auth_a.create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![]).with_cred_type("password");
    assert!(provider.finish_registration(&reg_a, &bad_type_reg, None, NOW + 1).is_err());

    // Wrong ceremony type ("webauthn.get" submitted to registration) rejected.
    let mut wrong_ceremony = auth_a.create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![]);
    wrong_ceremony.response.client_data_json =
        URL_SAFE_NO_PAD.encode(build_client_data_json("webauthn.get", &reg_a.challenge_b64, ORIGIN, None));
    assert!(provider.finish_registration(&reg_a, &wrong_ceremony, None, NOW + 1).is_err());

    // topOrigin present in clientDataJSON rejected.
    let mut top_origin_reg = auth_a.create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![]);
    let top_origin_cd = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_a.challenge_b64,
        "origin": ORIGIN,
        "topOrigin": "https://outer.attacker.example"
    }))
    .unwrap();
    top_origin_reg.response.client_data_json = URL_SAFE_NO_PAD.encode(top_origin_cd);
    assert!(provider.finish_registration(&reg_a, &top_origin_reg, None, NOW + 1).is_err());

    // Register both users cleanly.
    let cred_a = provider
        .finish_registration(
            &reg_a,
            &auth_a.create_registration_response(&reg_a.challenge_b64, 0x41, None, None, vec![]),
            None,
            NOW + 1,
        )
        .unwrap();
    let cred_b = provider
        .finish_registration(
            &reg_b,
            &auth_b.create_registration_response(&reg_b.challenge_b64, 0x41, None, None, vec![]),
            None,
            NOW + 1,
        )
        .unwrap();

    // start_authentication rejects empty credentials or another user's credential for username-first login.
    assert!(provider.start_authentication(Some("u-a"), &[], NOW + 2).is_err());
    assert!(provider.start_authentication(Some("u-a"), std::slice::from_ref(&cred_b), NOW + 2).is_err());

    // Cross-user credential swap at finish_authentication rejected even with valid signature from B.
    let (auth_state_a, _) = provider.start_authentication(Some("u-a"), std::slice::from_ref(&cred_a), NOW + 2).unwrap();
    let assert_b = auth_b.create_assertion_response(&auth_state_a.challenge_b64, 0x01, 1, Some("u-b"), None, None);
    assert!(provider.finish_authentication(&auth_state_a, &cred_b, &assert_b, NOW + 3).is_err());
}

#[test]
fn discoverable_user_handle_and_allowed_credential_ids_invariants() {
    let provider = default_provider();
    let auth = VirtualAuthenticator::new(CoseAlgorithm::EdDsa, b"cred-disc-strict");
    let (reg_state, _) = provider.start_registration("u-disc", "alice", "Alice", &[], NOW).unwrap();
    let reg_resp = auth.create_registration_response(&reg_state.challenge_b64, 0x41, None, None, vec![]);
    let cred = provider.finish_registration(&reg_state, &reg_resp, None, NOW + 1).unwrap();

    // 1. Discoverable login MUST reject missing user_handle (None), empty user_handle (Some("")), and mismatched user_handle.
    let (disc_state, _) = provider.start_authentication(None, &[], NOW + 2).unwrap();
    let assert_none_uh = auth.create_assertion_response(&disc_state.challenge_b64, 0x01, 1, None, None, None);
    assert!(matches!(
        provider.finish_authentication(&disc_state, &cred, &assert_none_uh, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    let mut assert_empty_uh =
        auth.create_assertion_response(&disc_state.challenge_b64, 0x01, 1, Some("u-disc"), None, None);
    assert_empty_uh.response.user_handle = Some(String::new());
    assert!(matches!(
        provider.finish_authentication(&disc_state, &cred, &assert_empty_uh, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    let assert_wrong_uh =
        auth.create_assertion_response(&disc_state.challenge_b64, 0x01, 1, Some("u-other"), None, None);
    assert!(matches!(
        provider.finish_authentication(&disc_state, &cred, &assert_wrong_uh, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // Valid discoverable login with matching user_handle succeeds.
    let assert_ok = auth.create_assertion_response(&disc_state.challenge_b64, 0x01, 1, Some("u-disc"), None, None);
    assert!(provider.finish_authentication(&disc_state, &cred, &assert_ok, NOW + 3).unwrap().into_verified().is_ok());

    // 2. Username-first challenge state with empty allowed_credential_ids MUST be rejected.
    let empty_allow_state: AuthenticationChallengeState = serde_json::from_value(serde_json::json!({
        "challenge_id": "cid-1",
        "challenge_b64": disc_state.challenge_b64,
        "user_id": "u-disc",
        "allowed_credential_ids": [],
        "created_at": NOW,
        "expires_at": NOW + 300
    }))
    .unwrap();
    assert!(matches!(
        provider.finish_authentication(&empty_allow_state, &cred, &assert_ok, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // 3. Discoverable challenge state (user_id: None) with non-empty allowed_credential_ids MUST be rejected.
    let inconsistent_disc_state: AuthenticationChallengeState = serde_json::from_value(serde_json::json!({
        "challenge_id": "cid-2",
        "challenge_b64": disc_state.challenge_b64,
        "user_id": null,
        "allowed_credential_ids": [cred.credential_id_b64],
        "created_at": NOW,
        "expires_at": NOW + 300
    }))
    .unwrap();
    assert!(matches!(
        provider.finish_authentication(&inconsistent_disc_state, &cred, &assert_ok, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));
}

#[test]
fn backup_eligible_immutability_label_error_empty_store_fields_and_none_att_stmt() {
    let provider = default_provider();

    // 1. M-2: Backup Eligibility (BE) MUST NOT flip between registration and authentication.
    // Case A: registered with BE=false (0x41), assertion flips BE=true (0x09 = UP | BE) -> rejected!
    let auth_no_be = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-be-false");
    let (reg1, _) = provider.start_registration("u-be", "alice", "Alice", &[], NOW).unwrap();
    let reg_resp1 = auth_no_be.create_registration_response(&reg1.challenge_b64, 0x41, None, None, vec![]);
    let cred_no_be = provider.finish_registration(&reg1, &reg_resp1, None, NOW + 1).unwrap();
    assert!(!cred_no_be.backup_eligible);

    let (st1, _) = provider.start_authentication(Some("u-be"), std::slice::from_ref(&cred_no_be), NOW + 2).unwrap();
    let flip_true = auth_no_be.create_assertion_response(&st1.challenge_b64, 0x09, 1, None, None, None);
    assert!(matches!(
        provider.finish_authentication(&st1, &cred_no_be, &flip_true, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // Case B: registered with BE=true (0x49 = UP | BE | AT), assertion flips BE=false (0x01 = UP) -> rejected!
    let auth_be = VirtualAuthenticator::new(CoseAlgorithm::Es256, b"cred-be-true");
    let (reg2, _) = provider.start_registration("u-be", "alice", "Alice", &[], NOW).unwrap();
    let reg_resp2 = auth_be.create_registration_response(&reg2.challenge_b64, 0x49, None, None, vec![]);
    let cred_be = provider.finish_registration(&reg2, &reg_resp2, None, NOW + 1).unwrap();
    assert!(cred_be.backup_eligible);

    let (st2, _) = provider.start_authentication(Some("u-be"), std::slice::from_ref(&cred_be), NOW + 2).unwrap();
    let flip_false = auth_be.create_assertion_response(&st2.challenge_b64, 0x01, 1, None, None, None);
    assert!(matches!(
        provider.finish_authentication(&st2, &cred_be, &flip_false, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // 2. L-1: Invalid client-supplied label returns InvalidCredentials (not Config / 500).
    let long_label = "x".repeat(129);
    assert!(matches!(
        provider.finish_registration(&reg1, &reg_resp1, Some(long_label), NOW + 1),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        provider.finish_registration(&reg1, &reg_resp1, Some("bad\nlabel".to_owned()), NOW + 1),
        Err(AuthError::InvalidCredentials)
    ));

    // 3. L-2: Empty stored credential_id_b64 or empty user_id rejected in finish_authentication,
    //    and oversized base64url userHandle rejected cleanly before allocation.
    let valid_assert = auth_no_be.create_assertion_response(&st1.challenge_b64, 0x01, 1, None, None, None);
    let mut empty_id_cred = cred_no_be.clone();
    empty_id_cred.credential_id_b64 = String::new();
    assert!(matches!(
        provider.finish_authentication(&st1, &empty_id_cred, &valid_assert, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));
    let mut missing_owner_cred = cred_no_be.clone();
    missing_owner_cred.user_id = String::new();
    assert!(matches!(
        provider.finish_authentication(&st1, &missing_owner_cred, &valid_assert, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));
    let mut huge_uh_assert = valid_assert;
    huge_uh_assert.response.user_handle = Some("A".repeat(200));
    assert!(matches!(
        provider.finish_authentication(&st1, &cred_no_be, &huge_uh_assert, NOW + 3),
        Err(AuthError::InvalidCredentials)
    ));

    // 4. L-3: W3C §8.7 `fmt: "none"` MUST have an empty `attStmt` map `{}`.
    let ad = auth_no_be.build_registration_auth_data(0x41, None);
    let non_empty_stmt_map = CborValue::Map(vec![
        (CborValue::Text("fmt".to_owned()), CborValue::Text("none".to_owned())),
        (
            CborValue::Text("attStmt".to_owned()),
            CborValue::Map(vec![(CborValue::Text("sig".to_owned()), CborValue::Bytes(vec![0x01]))]),
        ),
        (CborValue::Text("authData".to_owned()), CborValue::Bytes(ad)),
    ]);
    let mut bad_att_obj = Vec::new();
    ciborium::into_writer(&non_empty_stmt_map, &mut bad_att_obj).unwrap();
    let cd = build_client_data_json("webauthn.create", &reg1.challenge_b64, ORIGIN, None);
    let bad_none_resp = RegistrationCredentialResponse::new(
        auth_no_be.cred_id_b64(),
        AuthenticatorAttestationResponse::new(URL_SAFE_NO_PAD.encode(cd), URL_SAFE_NO_PAD.encode(bad_att_obj), vec![]),
    );
    assert!(matches!(
        provider.finish_registration(&reg1, &bad_none_resp, None, NOW + 1),
        Err(AuthError::InvalidCredentials)
    ));
}
