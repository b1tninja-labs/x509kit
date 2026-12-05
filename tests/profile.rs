//! The optional profile lint (`x509kit::profile`): each rule fires on the case that breaks it, stays silent on the
//! nearest case that does not, and a clean certificate has no finding at all. Every case is built with the DER writer
//! of `tests/common`; the section each rule comes from is in `docs/notes/profile.md`.

mod common;

use common::{
    Cert, alg, atv, bits, boolean, cn, ctx, extension, gen_time, int, name, null, octets, oid, rdn,
    seq, tlv, utc,
};
use x509kit::oids;
use x509kit::profile::{Finding, Findings, Requirement, lint, lint_with};
use x509kit::{Policy, read, read_with};

use Finding::*;

const NONE: [&str; 0] = [];

fn ski() -> Vec<u8> {
    extension(oids::SUBJECT_KEY_IDENTIFIER, false, &octets(&[1; 20]))
}

fn aki() -> Vec<u8> {
    extension(
        oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &seq(&[&tlv(0x80, &[2; 20])]),
    )
}

fn key_usage(critical: bool, unused: u8, byte: u8) -> Vec<u8> {
    extension(oids::KEY_USAGE, critical, &bits(unused, &[byte]))
}

const DIGITAL_SIGNATURE: (u8, u8) = (7, 0x80);
const KEY_CERT_SIGN: (u8, u8) = (2, 0x04);
const CRL_SIGN: (u8, u8) = (1, 0x02);

fn ku(critical: bool, (unused, byte): (u8, u8)) -> Vec<u8> {
    key_usage(critical, unused, byte)
}

fn bc(critical: bool, ca: bool, path_len: Option<i64>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if ca {
        parts.push(boolean(true));
    }
    if let Some(n) = path_len {
        parts.push(int(n));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    extension(oids::BASIC_CONSTRAINTS, critical, &seq(&refs))
}

fn san(critical: bool, names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    extension(oids::SUBJECT_ALT_NAME, critical, &seq(&refs))
}

fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}

fn findings(cert: &Cert) -> Findings {
    let der = cert.build();
    let c = read(&der).expect("the fixture reads strict");
    lint(&c)
}

fn ids(cert: &Cert) -> Vec<&'static str> {
    findings(cert).iter().map(Finding::id).collect()
}

/// A certificate that breaks nothing: an end entity with the key identifiers and a critical key usage.
fn clean_end_entity() -> Cert {
    Cert::default().extensions(&[ski(), aki(), ku(true, DIGITAL_SIGNATURE)])
}

fn clean_ca() -> Cert {
    Cert::default().extensions(&[
        ski(),
        aki(),
        bc(true, true, Some(0)),
        ku(true, KEY_CERT_SIGN),
    ])
}

fn with(mut cert: Cert, tail: &[Vec<u8>]) -> Cert {
    cert.tail.splice(0..0, tail.iter().cloned());
    cert
}

#[test]
fn clean_certificates_have_no_finding() {
    assert_eq!(ids(&clean_end_entity()), Vec::<&str>::new());
    assert_eq!(ids(&clean_ca()), Vec::<&str>::new());
    assert!(findings(&clean_ca()).is_empty());
    // A self-issued CA need not carry an authority key identifier (RFC 5280 4.2.1.1 paragraph 2).
    let mut root =
        Cert::default().extensions(&[ski(), bc(true, true, None), ku(true, KEY_CERT_SIGN)]);
    root.issuer = root.subject.clone();
    assert_eq!(ids(&root), Vec::<&str>::new());
    // The same certificate with a different issuer is missing the identifier.
    assert_eq!(
        ids(&Cert::default().extensions(&[ski(), bc(true, true, None), ku(true, KEY_CERT_SIGN)])),
        ["missing-authority-key-identifier"]
    );
}

#[test]
fn serial_numbers_are_positive_and_at_most_20_octets() {
    let case = |contents: &[u8]| {
        let mut c = clean_end_entity();
        c.serial = tlv(0x02, contents);
        ids(&c)
    };
    let mut twenty = vec![0x7f];
    twenty.extend([0x11; 19]);
    assert_eq!(twenty.len(), 20);
    assert_eq!(case(&twenty), NONE);
    let mut twenty_one = vec![0x00, 0x80];
    twenty_one.extend([0x11; 19]);
    assert_eq!(twenty_one.len(), 21);
    assert_eq!(case(&twenty_one), ["serial-too-long"]);
    // 20 octets with the top bit set: negative, and not too long.
    let mut negative = vec![0x80];
    negative.extend([0x11; 19]);
    assert_eq!(case(&negative), ["serial-not-positive"]);
    assert_eq!(case(&[0]), ["serial-not-positive"]);
    assert_eq!(case(&[0xff]), ["serial-not-positive"]);
    assert_eq!(case(&[1]), NONE);
    assert_eq!(case(&[0x00, 0xff]), NONE);
    assert_eq!(case(&[0x7f]), NONE);
    // Both at once: 21 octets, the first of them 0xff (negative as encoded).
    let mut both = vec![0xff];
    both.extend([0x11; 20]);
    assert_eq!(case(&both), ["serial-too-long", "serial-not-positive"]);
}

#[test]
fn unique_identifiers_are_reported_either_way() {
    let issuer_id = tlv(0x81, &[0, 0xaa]);
    let subject_id = tlv(0x82, &[0, 0xbb]);
    let base = || clean_end_entity();
    assert_eq!(
        ids(&with(base(), std::slice::from_ref(&issuer_id))),
        ["unique-identifiers-present"]
    );
    assert_eq!(
        ids(&with(base(), std::slice::from_ref(&subject_id))),
        ["unique-identifiers-present"]
    );
    assert_eq!(
        ids(&with(base(), &[issuer_id, subject_id])),
        ["unique-identifiers-present"]
    );
}

#[test]
fn validity_dates_use_the_alternative_the_profile_names() {
    let case = |not_before: Vec<u8>, not_after: Vec<u8>| {
        let mut c = clean_end_entity();
        c.validity = seq(&[&not_before, &not_after]);
        ids(&c)
    };
    assert_eq!(case(utc("260101000000Z"), utc("491231235959Z")), NONE);
    assert_eq!(
        case(utc("260101000000Z"), gen_time("20500101000000Z")),
        NONE
    );
    assert_eq!(
        case(utc("260101000000Z"), gen_time("99991231235959Z")),
        NONE
    );
    // GeneralizedTime for 2049, and either field on its own.
    let bad = ["validity-time-encoding"];
    assert_eq!(case(utc("260101000000Z"), gen_time("20491231235959Z")), bad);
    assert_eq!(case(gen_time("20260101000000Z"), utc("360101000000Z")), bad);
    assert_eq!(
        case(gen_time("20260101000000Z"), gen_time("20360101000000Z")),
        bad
    );
}

#[test]
fn signature_algorithm_parameters_follow_the_algorithm() {
    let mut c = clean_end_entity();
    c.sig = alg(oids::ECDSA_WITH_SHA256, Some(&null()));
    assert_eq!(ids(&c), ["signature-algorithm-parameters"]);
    // NULL is required for md5WithRSA and sha1WithRSA and allowed for sha256WithRSA, and none is refused for DSA.
    for (arcs, params, bad) in [
        (oids::SHA256_WITH_RSA_ENCRYPTION, Some(null()), false),
        (oids::SHA256_WITH_RSA_ENCRYPTION, None, false),
        (oids::SHA1_WITH_RSA_ENCRYPTION, None, true),
        (oids::SHA1_WITH_RSA_ENCRYPTION, Some(null()), false),
        (oids::ID_ED25519, Some(null()), true),
        (oids::ID_ED25519, None, false),
    ] {
        let mut c = clean_end_entity();
        c.sig = alg(arcs, params.as_deref());
        assert_eq!(!ids(&c).is_empty(), bad, "{arcs:?}");
    }
    // An algorithm the table does not know is not judged.
    let mut c = clean_end_entity();
    c.sig = alg(&[1, 2, 3, 4, 5], Some(&null()));
    assert_eq!(ids(&c), NONE);
}

#[test]
fn legacy_string_types_are_reported_in_the_subject_and_the_issuer() {
    let legacy =
        |tag: u8, bytes: &[u8]| name(&[rdn(&[atv(oids::AT_COMMON_NAME, &tlv(tag, bytes))])]);
    for (tag, bytes) in [
        (0x14u8, &b"x"[..]),
        (0x1e, &[0u8, b'x'][..]),
        (0x1c, &[0u8, 0, 0, b'x'][..]),
    ] {
        let mut subject = clean_end_entity();
        subject.subject = legacy(tag, bytes);
        assert_eq!(ids(&subject), ["legacy-string-in-subject"], "{tag}");
        let mut issuer = clean_end_entity();
        issuer.issuer = legacy(tag, bytes);
        assert_eq!(ids(&issuer), ["legacy-string-in-issuer"], "{tag}");
    }
    // Printable, UTF-8 and IA5 are not legacy; a legacy value in a later attribute still counts.
    let mut c = clean_end_entity();
    c.subject = name(&[
        rdn(&[atv(oids::AT_COMMON_NAME, &common::printable("x"))]),
        rdn(&[
            atv(oids::AT_ORGANIZATION_NAME, &common::utf8("o")),
            atv(oids::EMAIL_ADDRESS, &common::ia5("a@b")),
        ]),
    ]);
    assert_eq!(ids(&c), NONE);
    c.subject = name(&[
        cn("first"),
        rdn(&[atv(oids::AT_ORGANIZATION_NAME, &tlv(0x14, b"o"))]),
    ]);
    assert_eq!(ids(&c), ["legacy-string-in-subject"]);
}

#[test]
fn an_extension_that_does_not_decode_is_a_finding_and_silences_its_rules() {
    // keyUsage with no bit set.
    let c = Cert::default().extensions(&[
        ski(),
        aki(),
        extension(oids::KEY_USAGE, true, &bits(0, &[0])),
    ]);
    assert_eq!(ids(&c), ["malformed-extension"]);
    // Unparsed by the strict reader: an encoded critical FALSE.
    let encoded_false = seq(&[
        &oid(oids::KEY_USAGE),
        &boolean(false),
        &octets(&bits(7, &[0x80])),
    ]);
    let c = Cert::default().extensions(&[ski(), aki(), encoded_false.clone()]);
    assert_eq!(ids(&c), ["malformed-extension"]);
    // The same certificate read leniently decodes it, and the lint then finds the key usage not critical.
    let der = c.build();
    let read_lenient = read_with(&der, &Policy::LENIENT).unwrap();
    assert_eq!(
        lint_with(&read_lenient, &Policy::LENIENT)
            .iter()
            .map(Finding::id)
            .collect::<Vec<_>>(),
        ["key-usage-not-critical"]
    );
    // A malformed basicConstraints does not make the lint guess about cA.
    let c = Cert::default().extensions(&[
        ski(),
        aki(),
        extension(oids::BASIC_CONSTRAINTS, true, &tlv(0x04, &[])),
        ku(true, KEY_CERT_SIGN),
    ]);
    assert_eq!(ids(&c), ["malformed-extension", "key-cert-sign-without-ca"]);
}

#[test]
fn an_empty_subject_needs_a_critical_subject_alt_name() {
    let empty = || Cert {
        subject: name(&[]),
        ..Cert::default()
    };
    let exts = |san_ext: Option<Vec<u8>>| {
        let mut v = vec![ski(), aki(), ku(true, DIGITAL_SIGNATURE)];
        v.extend(san_ext);
        v
    };
    assert_eq!(
        ids(&empty().extensions(&exts(None))),
        ["empty-subject-without-alt-name"]
    );
    assert_eq!(
        ids(&empty().extensions(&exts(Some(san(false, &[dns("a.example")]))))),
        ["empty-subject-alt-name-not-critical"]
    );
    assert_eq!(
        ids(&empty().extensions(&exts(Some(san(true, &[dns("a.example")]))))),
        NONE
    );
    // A named subject: a SAN is fine, and critical is advised against.
    assert_eq!(
        ids(&Cert::default().extensions(&exts(Some(san(false, &[dns("a.example")]))))),
        NONE
    );
    assert_eq!(
        ids(&Cert::default().extensions(&exts(Some(san(true, &[dns("a.example")]))))),
        ["alt-name-critical-with-subject"]
    );
    assert_eq!(
        Finding::AltNameCriticalWithSubject.requirement(),
        Requirement::Should
    );
}

#[test]
fn a_certificate_authority_has_a_name() {
    let mut c = clean_ca();
    c.subject = name(&[]);
    // No subjectAltName either, so both rules speak.
    assert_eq!(
        ids(&c),
        ["ca-subject-empty", "empty-subject-without-alt-name"]
    );
}

#[test]
fn alt_name_entries_must_not_be_empty() {
    let case =
        |names: &[Vec<u8>]| ids(&Cert::default().extensions(&[ski(), aki(), san(false, names)]));
    assert_eq!(
        case(&[dns("a"), tlv(0x81, b"a@b"), tlv(0x86, b"x:y")]),
        NONE
    );
    assert_eq!(case(&[tlv(0x81, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[tlv(0x82, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[tlv(0x86, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[dns("a"), tlv(0x86, b"")]), ["alt-name-empty-name"]);
    assert_eq!(case(&[dns(" ")]), ["alt-name-dns-space"]);
    assert_eq!(case(&[dns("a"), dns(" ")]), ["alt-name-dns-space"]);
    assert_eq!(case(&[dns("  ")]), NONE);
    assert_eq!(case(&[tlv(0x87, &[10, 0, 0, 1])]), NONE);
}

#[test]
fn basic_constraints_of_a_signing_ca_must_be_critical() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    // Signing key (keyCertSign) or no key usage at all: critical is a MUST.
    assert_eq!(
        case(&[bc(false, true, None), ku(true, KEY_CERT_SIGN)]),
        ["basic-constraints-not-critical"]
    );
    assert_eq!(
        case(&[bc(false, true, None)]),
        ["basic-constraints-not-critical", "ca-without-key-usage"]
    );
    // A CA key used only for CRLs may carry it either way (4.2.1.9 paragraph 4).
    assert_eq!(case(&[bc(false, true, None), ku(true, CRL_SIGN)]), NONE);
    assert_eq!(case(&[bc(true, true, None), ku(true, KEY_CERT_SIGN)]), NONE);
    // basicConstraints that does not assert cA is never held to the CA rule, with or without a key usage.
    assert_eq!(case(&[bc(false, false, None)]), NONE);
    assert_eq!(
        case(&[bc(false, false, None), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    // An end entity may carry it either way.
    assert_eq!(
        case(&[bc(false, false, None), ku(true, DIGITAL_SIGNATURE)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, false, None), ku(true, DIGITAL_SIGNATURE)]),
        NONE
    );
}

#[test]
fn key_cert_sign_needs_ca() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    assert_eq!(
        case(&[bc(true, false, None), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca"]
    );
    assert_eq!(case(&[bc(true, true, None), ku(true, KEY_CERT_SIGN)]), NONE);
    assert_eq!(case(&[ku(true, CRL_SIGN)]), NONE);
}

#[test]
fn path_len_constraint_needs_ca_and_key_cert_sign() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[bc(true, true, Some(2)), ku(true, KEY_CERT_SIGN)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, true, Some(0)), ku(true, KEY_CERT_SIGN)]),
        NONE
    );
    assert_eq!(
        case(&[bc(true, false, Some(1)), ku(true, DIGITAL_SIGNATURE)]),
        ["path-len-without-ca"]
    );
    // pathLen without cA and with keyCertSign: both the missing cA and the keyCertSign-without-cA are named.
    assert_eq!(
        case(&[bc(true, false, Some(1)), ku(true, KEY_CERT_SIGN)]),
        ["key-cert-sign-without-ca", "path-len-without-ca"]
    );
    assert_eq!(
        case(&[bc(true, true, Some(1)), ku(true, CRL_SIGN)]),
        ["path-len-without-key-cert-sign"]
    );
    // Paragraph 5 counts an absent keyUsage as not asserting keyCertSign.
    assert_eq!(
        case(&[bc(true, true, Some(1))]),
        ["path-len-without-key-cert-sign", "ca-without-key-usage"]
    );
}

#[test]
fn key_usage_is_required_of_a_ca_and_advised_critical() {
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki()];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(
        case(&[ku(false, DIGITAL_SIGNATURE)]),
        ["key-usage-not-critical"]
    );
    assert_eq!(
        case(&[bc(true, true, None), ku(false, KEY_CERT_SIGN)]),
        ["key-usage-not-critical"]
    );
    assert_eq!(
        Finding::KeyUsageNotCritical.requirement(),
        Requirement::Should
    );
    assert_eq!(Finding::CaWithoutKeyUsage.requirement(), Requirement::Must);
}

#[test]
fn key_identifiers_are_present_where_the_profile_asks() {
    let case = |cert: Cert| ids(&cert);
    // A CA without a subject key identifier: a MUST; an end entity: a SHOULD.
    assert_eq!(
        case(Cert::default().extensions(&[aki(), bc(true, true, None), ku(true, KEY_CERT_SIGN)])),
        ["ca-without-subject-key-identifier"]
    );
    assert_eq!(
        case(Cert::default().extensions(&[aki(), ku(true, DIGITAL_SIGNATURE)])),
        ["end-entity-without-subject-key-identifier"]
    );
    assert_eq!(
        Finding::EndEntityWithoutSubjectKeyIdentifier.requirement(),
        Requirement::Should
    );
    // No extensions at all: no identifiers, and no authority key identifier for a different issuer.
    assert_eq!(
        case(Cert::default()),
        [
            "end-entity-without-subject-key-identifier",
            "missing-authority-key-identifier"
        ]
    );
    // An authority key identifier with only the issuer and serial pair has no keyIdentifier.
    let no_key_id = extension(
        oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &seq(&[&ctx(1, true, &tlv(0x82, b"ca.example")), &tlv(0x82, &[5])]),
    );
    assert_eq!(
        case(Cert::default().extensions(&[ski(), no_key_id, ku(true, DIGITAL_SIGNATURE)])),
        ["missing-authority-key-identifier"]
    );
    // Self-issued: nothing missing.
    let mut c = Cert::default().extensions(&[ski(), ku(true, DIGITAL_SIGNATURE)]);
    c.issuer = c.subject.clone();
    assert_eq!(case(c), NONE);
}

/// The extensions whose criticality the profile fixes, each with the finding its breach gives and the criticality
/// the rule wants. Values are not decodable on purpose: the criticality rule reads the flag and not the value.
const FIXED: &[(&[u64], Finding, bool)] = &[
    (
        oids::AUTHORITY_KEY_IDENTIFIER,
        AuthorityKeyIdentifierCritical,
        false,
    ),
    (
        oids::SUBJECT_KEY_IDENTIFIER,
        SubjectKeyIdentifierCritical,
        false,
    ),
    (oids::NAME_CONSTRAINTS, NameConstraintsNotCritical, true),
    (oids::POLICY_CONSTRAINTS, PolicyConstraintsNotCritical, true),
    (oids::INHIBIT_ANY_POLICY, InhibitAnyPolicyNotCritical, true),
    (oids::POLICY_MAPPINGS, PolicyMappingsNotCritical, true),
    (
        oids::SUBJECT_DIRECTORY_ATTRIBUTES,
        SubjectDirectoryAttributesCritical,
        false,
    ),
    (
        oids::AUTHORITY_INFO_ACCESS,
        AuthorityInfoAccessCritical,
        false,
    ),
    (oids::SUBJECT_INFO_ACCESS, SubjectInfoAccessCritical, false),
    (
        oids::CRL_DISTRIBUTION_POINTS,
        CrlDistributionPointsCritical,
        false,
    ),
    (oids::FRESHEST_CRL, FreshestCrlCritical, false),
    (oids::NO_REV_AVAIL, NoRevAvailCritical, false),
];

#[test]
fn criticality_of_the_fixed_extensions() {
    for (arcs, finding, wants_critical) in FIXED {
        for critical in [false, true] {
            let c = Cert::default().extensions(&[extension(arcs, critical, &seq(&[]))]);
            let found = findings(&c);
            assert_eq!(
                found.contains(*finding),
                critical != *wants_critical,
                "{arcs:?} critical={critical}"
            );
            // Only that extension's own rule fires on it (the value does not decode, which is its own finding).
            let others: Vec<_> = found
                .iter()
                .filter(|f| {
                    ![
                        *finding,
                        MalformedExtension,
                        MissingAuthorityKeyIdentifier,
                        EndEntityWithoutSubjectKeyIdentifier,
                    ]
                    .contains(f)
                })
                .collect();
            assert!(others.is_empty(), "{arcs:?}: {others:?}");
        }
    }
    // The requirement of each rule is the text's: SHOULD for the four that say SHOULD.
    for (_, finding, _) in FIXED {
        let should = matches!(
            finding,
            PolicyMappingsNotCritical | CrlDistributionPointsCritical
        );
        assert_eq!(
            finding.requirement() == Requirement::Should,
            should,
            "{finding:?}"
        );
    }
}

#[test]
fn a_critical_ext_key_usage_with_any_extended_key_usage_is_advised_against() {
    let eku = |critical: bool, purposes: &[&[u64]]| {
        let items: Vec<Vec<u8>> = purposes.iter().map(|p| oid(p)).collect();
        let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        ids(&Cert::default().extensions(&[
            ski(),
            aki(),
            ku(true, DIGITAL_SIGNATURE),
            extension(oids::EXT_KEY_USAGE, critical, &seq(&refs)),
        ]))
    };
    assert_eq!(
        eku(true, &[oids::ANY_EXTENDED_KEY_USAGE]),
        ["any-extended-key-usage-critical"]
    );
    assert_eq!(
        eku(true, &[oids::KP_SERVER_AUTH, oids::ANY_EXTENDED_KEY_USAGE]),
        ["any-extended-key-usage-critical"]
    );
    assert_eq!(eku(false, &[oids::ANY_EXTENDED_KEY_USAGE]), NONE);
    assert_eq!(eku(true, &[oids::KP_SERVER_AUTH]), NONE);
}

#[test]
fn no_rev_avail_excludes_cas_and_revocation_pointers() {
    let no_rev = |critical: bool| extension(oids::NO_REV_AVAIL, critical, &null());
    let crldp = extension(oids::CRL_DISTRIBUTION_POINTS, false, &seq(&[]));
    let freshest = extension(oids::FRESHEST_CRL, false, &seq(&[]));
    let aia = |method: &[u64]| {
        extension(
            oids::AUTHORITY_INFO_ACCESS,
            false,
            &seq(&[&seq(&[&oid(method), &tlv(0x86, b"http://ocsp.example")])]),
        )
    };
    let case = |exts: &[Vec<u8>]| {
        let mut all = vec![ski(), aki(), ku(true, DIGITAL_SIGNATURE)];
        all.extend(exts.iter().cloned());
        ids(&Cert::default().extensions(&all))
    };
    assert_eq!(case(&[no_rev(false)]), NONE);
    assert_eq!(case(&[no_rev(true)]), ["no-rev-avail-critical"]);
    assert_eq!(
        case(&[no_rev(false), aia(oids::AD_CA_ISSUERS)]),
        NONE,
        "an AIA that names no OCSP responder is allowed"
    );
    assert_eq!(
        case(&[no_rev(false), aia(oids::AD_OCSP)]),
        ["no-rev-avail-with-revocation-info"]
    );
    assert_eq!(
        case(&[no_rev(false), crldp.clone()]),
        ["malformed-extension", "no-rev-avail-with-revocation-info"]
    );
    assert_eq!(
        case(&[no_rev(false), freshest]),
        ["malformed-extension", "no-rev-avail-with-revocation-info"]
    );
    // Without noRevAvail the same extensions say nothing of the kind.
    assert_eq!(case(&[aia(oids::AD_OCSP)]), NONE);
    // A CA certificate.
    let ca = Cert::default().extensions(&[
        ski(),
        aki(),
        bc(true, true, None),
        ku(true, KEY_CERT_SIGN),
        no_rev(false),
    ]);
    assert_eq!(ids(&ca), ["no-rev-avail-in-ca"]);
    assert_eq!(Finding::NoRevAvailCritical.requirement(), Requirement::Must);
}

#[test]
fn the_catalogue_is_consistent() {
    let all = Finding::ALL;
    assert_eq!(all.len(), 38);
    for (i, a) in all.iter().enumerate() {
        assert!(
            a.id().chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "{a:?}"
        );
        assert!(
            a.anchor().starts_with("RFC 5280 ") || a.anchor().starts_with("RFC 9608 "),
            "{a:?}"
        );
        assert!(a.description().ends_with('.'), "{a:?}");
        for b in &all[i + 1..] {
            assert_ne!(a.id(), b.id());
            assert_ne!(a, b);
        }
    }
    // The rules the text puts as SHOULD, and no others.
    let should: Vec<_> = all
        .iter()
        .filter(|f| f.requirement() == Requirement::Should)
        .copied()
        .collect();
    assert_eq!(
        should,
        [
            LegacyStringInSubject,
            LegacyStringInIssuer,
            AltNameCriticalWithSubject,
            KeyUsageNotCritical,
            EndEntityWithoutSubjectKeyIdentifier,
            PolicyMappingsNotCritical,
            CrlDistributionPointsCritical,
            AnyExtendedKeyUsageCritical,
        ]
    );
    // Findings is a set in the order of ALL.
    let c = Cert {
        serial: int(0),
        sig: alg(oids::ECDSA_WITH_SHA256, Some(&null())),
        ..Cert::default()
    };
    let f = findings(&c);
    assert_eq!(f.len(), 4);
    assert!(f.contains(SerialNotPositive));
    assert!(f.contains(SignatureAlgorithmParameters));
    assert!(!f.contains(SerialTooLong));
    let order: Vec<_> = f.iter().collect();
    assert_eq!(
        order,
        [
            SerialNotPositive,
            SignatureAlgorithmParameters,
            EndEntityWithoutSubjectKeyIdentifier,
            MissingAuthorityKeyIdentifier
        ]
    );
    assert_eq!((&f).into_iter().count(), 4);
    assert!(Findings::default().is_empty());
    assert_eq!(Findings::default().iter().count(), 0);
    assert_eq!(Findings::default().len(), 0);
}

#[test]
fn the_openssl_certificates_and_the_real_ones_lint_without_panicking() {
    // No claim is made about what they contain beyond this: every one that reads also lints, and the answer is
    // the same on a second run. `docs/notes/profile.md` tabulates what the findings were.
    let mut linted = 0;
    for entry in std::fs::read_dir(format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"))).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "der") {
            continue;
        }
        let der = std::fs::read(&path).unwrap();
        if let Ok(cert) = read(&der) {
            assert_eq!(lint(&cert), lint(&cert));
            linted += 1;
        }
    }
    assert!(linted > 40, "{linted}");
}
