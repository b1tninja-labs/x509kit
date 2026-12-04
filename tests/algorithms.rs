//! Ignored stubs for the open rows of `ROADMAP.md` (`algorithms`). Fill a stub in when its row is built; never delete it.

mod common;

use common::fixture;

/// The RSA row, filled in: the RFC 5280 C.1 certificate's key through the certificate reader. The full set of
/// `RSAPublicKey` rules (parameters, integer forms, bit string) is in `keys::rsa_*`.
#[test]
fn rsa_public_key_decoder() {
    let der = fixture("rfc5280_c1.der");
    let cert = x509kit::read(&der).unwrap();
    let key = cert.tbs.spki.rsa_public_key().unwrap();
    assert_eq!(key.exponent, [0x01, 0x00, 0x01]);
    assert_eq!(key.modulus_magnitude().len(), 128);
    assert_eq!(key.modulus[0], 0, "the top bit of the modulus is set");
    assert_eq!(&key.modulus[1..], key.modulus_magnitude());
}

#[test]
#[ignore = "not implemented: ec parameters and point"]
fn ec_parameters_and_point() {
    unimplemented!();
}

#[test]
#[ignore = "not implemented: edwards and montgomery key rules"]
fn edwards_and_montgomery_key_rules() {
    unimplemented!();
}

#[test]
#[ignore = "not implemented: rsassa pss and signature parameter rules"]
fn rsassa_pss_and_signature_parameter_rules() {
    unimplemented!();
}

#[test]
#[ignore = "not implemented: dsa and legacy algorithms"]
fn dsa_and_legacy_algorithms() {
    unimplemented!();
}
