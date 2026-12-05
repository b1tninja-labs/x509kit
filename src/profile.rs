//! An optional profile lint: what RFC 5280 asks of a CA that the reader does not enforce.
//!
//! The reader ([`crate::read`]) refuses what is not a certificate. This module is separate: it takes a certificate
//! the reader accepted and reports each place it departs from the profile as a named [`Finding`], never as an error.
//! Nothing here is part of reading, nothing here decides trust, and a certificate with findings is still a
//! certificate. Each finding carries the section it comes from ([`Finding::anchor`]) and whether the text says
//! MUST or SHOULD ([`Finding::requirement`]); the notes in `docs/notes/profile.md` say what was read and what each
//! rule leaves out.
//!
//! The report is a bit set ([`Findings`]), so the lint allocates nothing and cannot fail. A rule that needs an
//! extension looks at the extension only when it decodes; an extension that does not decode is itself a finding
//! ([`Finding::MalformedExtension`]) and the rules that needed it are silent.
//!
//! ```
//! # let der: &[u8] = &[];
//! if let Ok(cert) = x509kit::read(der) {
//!     for finding in x509kit::profile::lint(&cert).iter() {
//!         let _ = (finding.id(), finding.anchor());
//!     }
//! }
//! ```

use crate::algorithms_more::SignatureAlgorithm;
use crate::cert::Certificate;
use crate::ext::{Decoded, Extension, ParsedExtension};
use crate::extvals::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsageBit};
use crate::general_name::{GeneralName, GeneralNames};
use crate::name::{AttributeValue, Name};
use crate::oids;
use crate::policy::Policy;

/// How firmly the text of the profile puts a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Requirement {
    /// The text says MUST or MUST NOT (of a conforming CA).
    Must,
    /// The text says SHOULD or SHOULD NOT (of a conforming CA).
    Should,
}

macro_rules! findings {
    ($($var:ident, $id:literal, $req:ident, $anchor:literal, $desc:literal;)*) => {
        /// One way a certificate departs from the RFC 5280 profile.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Finding {
            $(
                #[doc = $desc]
                $var,
            )*
        }

        impl Finding {
            /// Every finding, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$var),*];

            /// A short stable identifier, lower case with hyphens.
            #[must_use]
            pub const fn id(self) -> &'static str {
                match self {
                    $(Self::$var => $id,)*
                }
            }

            /// MUST or SHOULD.
            #[must_use]
            pub const fn requirement(self) -> Requirement {
                match self {
                    $(Self::$var => Requirement::$req,)*
                }
            }

            /// The section of the specification the rule comes from.
            #[must_use]
            pub const fn anchor(self) -> &'static str {
                match self {
                    $(Self::$var => $anchor,)*
                }
            }

            /// One sentence, for people.
            #[must_use]
            pub const fn description(self) -> &'static str {
                match self {
                    $(Self::$var => $desc,)*
                }
            }
        }
    };
}

findings! {
    SerialTooLong, "serial-too-long", Must, "RFC 5280 4.1.2.2 paragraph 2",
        "The serial number is longer than 20 octets.";
    SerialNotPositive, "serial-not-positive", Must, "RFC 5280 4.1.2.2 paragraphs 1 and 3",
        "The serial number is zero or negative.";
    UniqueIdentifiersPresent, "unique-identifiers-present", Must, "RFC 5280 4.1.2.8 paragraph 1",
        "The certificate carries an issuer or subject unique identifier.";
    ValidityTimeEncoding, "validity-time-encoding", Must, "RFC 5280 4.1.2.5 paragraph 2",
        "A validity date is not `UTCTime` through 2049 or `GeneralizedTime` from 2050.";
    SignatureAlgorithmParameters, "signature-algorithm-parameters", Must, "RFC 5280 4.1.1.2 and the RFC of the algorithm (RFC 3279, 4055, 5758, 8410)",
        "The signature algorithm identifier carries parameters its own specification does not allow.";
    LegacyStringInSubject, "legacy-string-in-subject", Should, "RFC 5280 4.1.2.6 paragraphs 4 and 7",
        "A subject attribute is a `TeletexString`, `BMPString` or `UniversalString`.";
    LegacyStringInIssuer, "legacy-string-in-issuer", Should, "RFC 5280 4.1.2.4 paragraph 10 (grep)",
        "An issuer attribute is a `TeletexString`, `BMPString` or `UniversalString`.";
    MalformedExtension, "malformed-extension", Must, "RFC 5280 4.2 paragraph 2 and appendix A.2",
        "An extension, or the value inside it, does not decode.";
    CaSubjectEmpty, "ca-subject-empty", Must, "RFC 5280 4.1.2.6 paragraph 1",
        "A certificate with cA asserted has an empty subject.";
    EmptySubjectWithoutAltName, "empty-subject-without-alt-name", Must, "RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3",
        "The subject is empty and there is no subjectAltName.";
    EmptySubjectAltNameNotCritical, "empty-subject-alt-name-not-critical", Must, "RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3",
        "The subject is empty and the subjectAltName is not critical.";
    AltNameCriticalWithSubject, "alt-name-critical-with-subject", Should, "RFC 5280 4.2.1.6 paragraph 3",
        "The subject is not empty and the subjectAltName is critical.";
    AltNameEmptyName, "alt-name-empty-name", Must, "RFC 5280 4.2.1.6 paragraph 12",
        "A subjectAltName holds an empty rfc822Name, dNSName or uniformResourceIdentifier.";
    AltNameDnsSpace, "alt-name-dns-space", Must, "RFC 5280 4.2.1.6 paragraph 6",
        "A subjectAltName holds a dNSName that is a single space.";
    BasicConstraintsNotCritical, "basic-constraints-not-critical", Must, "RFC 5280 4.2.1.9 paragraph 4",
        "A CA certificate whose key signs certificates has basicConstraints that is not critical.";
    KeyCertSignWithoutCa, "key-cert-sign-without-ca", Must, "RFC 5280 4.2.1.3 paragraph 11 and 4.2.1.9 paragraph 2",
        "keyCertSign is asserted and basicConstraints does not assert cA.";
    PathLenWithoutCa, "path-len-without-ca", Must, "RFC 5280 4.2.1.9 paragraph 5",
        "pathLenConstraint is present and cA is not asserted.";
    PathLenWithoutKeyCertSign, "path-len-without-key-cert-sign", Must, "RFC 5280 4.2.1.9 paragraph 5",
        "pathLenConstraint is present and keyUsage does not assert keyCertSign (an absent keyUsage does not).";
    CaWithoutKeyUsage, "ca-without-key-usage", Must, "RFC 5280 4.2.1.3 paragraph 2",
        "A certificate with cA asserted has no keyUsage extension.";
    KeyUsageNotCritical, "key-usage-not-critical", Should, "RFC 5280 4.2.1.3 paragraph 2",
        "keyUsage is present and not critical.";
    CaWithoutSubjectKeyIdentifier, "ca-without-subject-key-identifier", Must, "RFC 5280 4.2.1.2 paragraph 2",
        "A certificate with cA asserted has no subjectKeyIdentifier.";
    EndEntityWithoutSubjectKeyIdentifier, "end-entity-without-subject-key-identifier", Should, "RFC 5280 4.2.1.2 paragraph 7",
        "A certificate without cA has no subjectKeyIdentifier.";
    MissingAuthorityKeyIdentifier, "missing-authority-key-identifier", Must, "RFC 5280 4.2.1.1 paragraph 2",
        "A certificate whose issuer differs from its subject has no authorityKeyIdentifier with a keyIdentifier.";
    AuthorityKeyIdentifierCritical, "authority-key-identifier-critical", Must, "RFC 5280 4.2.1.1 paragraph 5",
        "authorityKeyIdentifier is critical.";
    SubjectKeyIdentifierCritical, "subject-key-identifier-critical", Must, "RFC 5280 4.2.1.2 paragraph 10",
        "subjectKeyIdentifier is critical.";
    NameConstraintsNotCritical, "name-constraints-not-critical", Must, "RFC 5280 4.2.1.10 paragraph 3",
        "nameConstraints is not critical.";
    PolicyConstraintsNotCritical, "policy-constraints-not-critical", Must, "RFC 5280 4.2.1.11 paragraph 6",
        "policyConstraints is not critical.";
    InhibitAnyPolicyNotCritical, "inhibit-any-policy-not-critical", Must, "RFC 5280 4.2.1.14 paragraph 2",
        "inhibitAnyPolicy is not critical.";
    PolicyMappingsNotCritical, "policy-mappings-not-critical", Should, "RFC 5280 4.2.1.5 paragraph 5",
        "policyMappings is not critical.";
    SubjectDirectoryAttributesCritical, "subject-directory-attributes-critical", Must, "RFC 5280 4.2.1.8 paragraph 1",
        "subjectDirectoryAttributes is critical.";
    AuthorityInfoAccessCritical, "authority-info-access-critical", Must, "RFC 5280 4.2.2.1 paragraph 1",
        "authorityInfoAccess is critical.";
    SubjectInfoAccessCritical, "subject-info-access-critical", Must, "RFC 5280 4.2.2.2 paragraph 1",
        "subjectInfoAccess is critical.";
    CrlDistributionPointsCritical, "crl-distribution-points-critical", Should, "RFC 5280 4.2.1.13 paragraph 1",
        "cRLDistributionPoints is critical.";
    FreshestCrlCritical, "freshest-crl-critical", Must, "RFC 5280 4.2.1.15 paragraph 1",
        "freshestCRL is critical.";
    AnyExtendedKeyUsageCritical, "any-extended-key-usage-critical", Should, "RFC 5280 4.2.1.12 paragraph 8",
        "extKeyUsage is critical and lists anyExtendedKeyUsage.";
    NoRevAvailCritical, "no-rev-avail-critical", Must, "RFC 9608 2 paragraph 3",
        "noRevAvail is critical.";
    NoRevAvailInCa, "no-rev-avail-in-ca", Must, "RFC 9608 3 paragraphs 1 and 2",
        "noRevAvail is present in a certificate with cA asserted.";
    NoRevAvailWithRevocationInfo, "no-rev-avail-with-revocation-info", Must, "RFC 9608 3 paragraph 2",
        "noRevAvail is present beside cRLDistributionPoints, freshestCRL or an id-ad-ocsp access method.";
}

const _: () = assert!(Finding::ALL.len() <= 64);

impl Finding {
    const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }
}

/// The findings of one certificate: a set of [`Finding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Findings(u64);

impl Findings {
    /// True when nothing was found.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// How many findings there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.count_ones() as usize
    }

    /// True when `finding` is in the set.
    #[must_use]
    pub const fn contains(&self, finding: Finding) -> bool {
        self.0 & finding.bit() != 0
    }

    /// The findings, in the order of [`Finding::ALL`].
    #[must_use]
    pub const fn iter(&self) -> FindingsIter {
        FindingsIter {
            bits: self.0,
            next: 0,
        }
    }

    const fn insert(&mut self, finding: Finding) {
        self.0 |= finding.bit();
    }
}

impl IntoIterator for &Findings {
    type Item = Finding;
    type IntoIter = FindingsIter;

    fn into_iter(self) -> FindingsIter {
        self.iter()
    }
}

/// Iterator of [`Finding`] over a [`Findings`].
#[derive(Clone, Debug)]
pub struct FindingsIter {
    bits: u64,
    next: usize,
}

impl Iterator for FindingsIter {
    type Item = Finding;

    fn next(&mut self) -> Option<Finding> {
        while let Some(&finding) = Finding::ALL.get(self.next) {
            self.next += 1;
            if self.bits & finding.bit() != 0 {
                return Some(finding);
            }
        }
        None
    }
}

/// Lint `cert` under [`Policy::STRICT`]. See [`lint_with`].
#[must_use]
pub fn lint(cert: &Certificate<'_>) -> Findings {
    lint_with(cert, &Policy::STRICT)
}

/// Lint `cert`, decoding its extensions under `policy` (use the policy the certificate was read with).
///
/// Every rule is a check of the certificate against the profile of a conforming CA; none of them is a statement
/// about whether the certificate can be trusted. The function does not fail and does not allocate.
#[must_use]
pub fn lint_with(cert: &Certificate<'_>, policy: &Policy) -> Findings {
    let mut out = Findings::default();
    serial(cert, &mut out);
    if cert.tbs.issuer_unique_id.is_some() || cert.tbs.subject_unique_id.is_some() {
        out.insert(Finding::UniqueIdentifiersPresent);
    }
    let validity = cert.tbs.validity;
    if !validity.not_before.uses_profile_alternative()
        || !validity.not_after.uses_profile_alternative()
    {
        out.insert(Finding::ValidityTimeEncoding);
    }
    if SignatureAlgorithm::from_identifier(cert.tbs.signature).is_err() {
        out.insert(Finding::SignatureAlgorithmParameters);
    }
    if has_legacy_string(cert.tbs.subject) {
        out.insert(Finding::LegacyStringInSubject);
    }
    if has_legacy_string(cert.tbs.issuer) {
        out.insert(Finding::LegacyStringInIssuer);
    }
    criticality(cert, policy, &mut out);
    structure(cert, policy, &mut out);
    out
}

/// RFC 5280 4.1.2.2: positive, at most 20 octets. The count is of the contents octets of the `INTEGER` as
/// encoded, so a 20-octet value whose top bit is set (one leading zero octet) is 21 and is reported.
fn serial(cert: &Certificate<'_>, out: &mut Findings) {
    let serial = cert.tbs.serial_number;
    if serial.len() > 20 {
        out.insert(Finding::SerialTooLong);
    }
    let negative = serial.first().is_some_and(|b| b & 0x80 != 0);
    if negative || serial == [0] {
        out.insert(Finding::SerialNotPositive);
    }
}

fn has_legacy_string(name: Name<'_>) -> bool {
    name.rdns().any(|rdn| {
        rdn.attributes().any(|a| {
            matches!(
                a.typed_value(),
                Ok(AttributeValue::Teletex(_)
                    | AttributeValue::Bmp(_)
                    | AttributeValue::Universal(_))
            )
        })
    })
}

/// Extensions whose criticality the profile fixes: the finding and whether the rule wants `critical` set.
const CRITICALITY: &[(&[u64], Finding, bool)] = &[
    (
        oids::AUTHORITY_KEY_IDENTIFIER,
        Finding::AuthorityKeyIdentifierCritical,
        false,
    ),
    (
        oids::SUBJECT_KEY_IDENTIFIER,
        Finding::SubjectKeyIdentifierCritical,
        false,
    ),
    (
        oids::NAME_CONSTRAINTS,
        Finding::NameConstraintsNotCritical,
        true,
    ),
    (
        oids::POLICY_CONSTRAINTS,
        Finding::PolicyConstraintsNotCritical,
        true,
    ),
    (
        oids::INHIBIT_ANY_POLICY,
        Finding::InhibitAnyPolicyNotCritical,
        true,
    ),
    (
        oids::POLICY_MAPPINGS,
        Finding::PolicyMappingsNotCritical,
        true,
    ),
    (
        oids::SUBJECT_DIRECTORY_ATTRIBUTES,
        Finding::SubjectDirectoryAttributesCritical,
        false,
    ),
    (
        oids::AUTHORITY_INFO_ACCESS,
        Finding::AuthorityInfoAccessCritical,
        false,
    ),
    (
        oids::SUBJECT_INFO_ACCESS,
        Finding::SubjectInfoAccessCritical,
        false,
    ),
    (
        oids::CRL_DISTRIBUTION_POINTS,
        Finding::CrlDistributionPointsCritical,
        false,
    ),
    (oids::FRESHEST_CRL, Finding::FreshestCrlCritical, false),
    (oids::NO_REV_AVAIL, Finding::NoRevAvailCritical, false),
];

/// The criticality table, the any-purpose rule and the extensions that do not decode.
fn criticality(cert: &Certificate<'_>, policy: &Policy, out: &mut Findings) {
    for extension in &cert.tbs.extensions {
        let Extension::Parsed(ext) = extension else {
            out.insert(Finding::MalformedExtension);
            continue;
        };
        for (arcs, finding, wants_critical) in CRITICALITY {
            if oids::is(&ext.oid, arcs) && ext.critical != *wants_critical {
                out.insert(*finding);
            }
        }
        match ext.decode(policy) {
            Err(_) => out.insert(Finding::MalformedExtension),
            Ok(Decoded::ExtendedKeyUsage(eku)) if ext.critical => {
                if eku
                    .iter()
                    .any(|purpose| oids::is(&purpose, oids::ANY_EXTENDED_KEY_USAGE))
                {
                    out.insert(Finding::AnyExtendedKeyUsageCritical);
                }
            }
            Ok(_) => {}
        }
    }
}

/// The decoded value of the extension with these arcs and its critical flag, `None` when absent or malformed.
fn decoded<'a>(
    cert: &Certificate<'a>,
    policy: &Policy,
    arcs: &[u64],
) -> Option<(Decoded<'a>, bool)> {
    let ext: ParsedExtension<'a> = cert.tbs.extensions.find(arcs)?;
    Some((ext.decode(policy).ok()?, ext.critical))
}

/// Rules that read two or more fields together.
fn structure(cert: &Certificate<'_>, policy: &Policy, out: &mut Findings) {
    let subject_empty = cert.tbs.subject.is_empty();
    let bc: Option<(BasicConstraints, bool)> = match decoded(cert, policy, oids::BASIC_CONSTRAINTS)
    {
        Some((Decoded::BasicConstraints(b), critical)) => Some((b, critical)),
        _ => None,
    };
    let ku: Option<(KeyUsage<'_>, bool)> = match decoded(cert, policy, oids::KEY_USAGE) {
        Some((Decoded::KeyUsage(k), critical)) => Some((k, critical)),
        _ => None,
    };
    let ca = bc.is_some_and(|(b, _)| b.ca);
    let key_cert_sign = ku.is_some_and(|(k, _)| k.has(KeyUsageBit::KeyCertSign));

    if ca && subject_empty {
        out.insert(Finding::CaSubjectEmpty);
    }
    if let Some((_, critical)) = bc {
        if ca && !critical && (ku.is_none() || key_cert_sign) {
            out.insert(Finding::BasicConstraintsNotCritical);
        }
    }
    if key_cert_sign && !ca {
        out.insert(Finding::KeyCertSignWithoutCa);
    }
    if bc.is_some_and(|(b, _)| b.path_len_constraint.is_some()) {
        if !ca {
            out.insert(Finding::PathLenWithoutCa);
        } else if !key_cert_sign {
            out.insert(Finding::PathLenWithoutKeyCertSign);
        }
    }
    if ca && ku.is_none() {
        out.insert(Finding::CaWithoutKeyUsage);
    }
    if ku.is_some_and(|(_, critical)| !critical) {
        out.insert(Finding::KeyUsageNotCritical);
    }

    let ski_present = cert
        .tbs
        .extensions
        .find(oids::SUBJECT_KEY_IDENTIFIER)
        .is_some();
    if !ski_present {
        out.insert(if ca {
            Finding::CaWithoutSubjectKeyIdentifier
        } else {
            Finding::EndEntityWithoutSubjectKeyIdentifier
        });
    }

    // "Self-signed" is the signature being made with the certificate's own key, which a lint cannot check;
    // identical issuer and subject encodings (a self-issued certificate) stand in for it.
    let self_issued = cert.tbs.issuer.content() == cert.tbs.subject.content();
    let key_identifier = match decoded(cert, policy, oids::AUTHORITY_KEY_IDENTIFIER) {
        Some((
            Decoded::AuthorityKeyIdentifier(AuthorityKeyIdentifier { key_identifier, .. }),
            _,
        )) => key_identifier,
        _ => None,
    };
    if !self_issued && key_identifier.is_none() {
        out.insert(Finding::MissingAuthorityKeyIdentifier);
    }

    alt_name(cert, policy, subject_empty, out);
    no_rev_avail(cert, policy, ca, out);
}

/// RFC 9608 3: a certificate that says no revocation information exists is not a CA and points to none.
fn no_rev_avail(cert: &Certificate<'_>, policy: &Policy, ca: bool, out: &mut Findings) {
    let extensions = &cert.tbs.extensions;
    if extensions.find(oids::NO_REV_AVAIL).is_none() {
        return;
    }
    if ca {
        out.insert(Finding::NoRevAvailInCa);
    }
    let ocsp = match decoded(cert, policy, oids::AUTHORITY_INFO_ACCESS) {
        Some((Decoded::AuthorityInfoAccess(aia), _)) => aia
            .iter()
            .any(|d| oids::is(&d.access_method, oids::AD_OCSP)),
        _ => false,
    };
    if ocsp
        || extensions.find(oids::CRL_DISTRIBUTION_POINTS).is_some()
        || extensions.find(oids::FRESHEST_CRL).is_some()
    {
        out.insert(Finding::NoRevAvailWithRevocationInfo);
    }
}

fn alt_name(cert: &Certificate<'_>, policy: &Policy, subject_empty: bool, out: &mut Findings) {
    let san = cert.tbs.extensions.find(oids::SUBJECT_ALT_NAME);
    match san {
        None if subject_empty => out.insert(Finding::EmptySubjectWithoutAltName),
        Some(ext) if subject_empty && !ext.critical => {
            out.insert(Finding::EmptySubjectAltNameNotCritical);
        }
        Some(ext) if !subject_empty && ext.critical => {
            out.insert(Finding::AltNameCriticalWithSubject);
        }
        _ => {}
    }
    let Some(ext) = san else { return };
    let Ok(names) = GeneralNames::decode(ext.value, policy) else {
        return;
    };
    for name in &names {
        match name {
            GeneralName::Rfc822Name("") | GeneralName::DnsName("") | GeneralName::Uri("") => {
                out.insert(Finding::AltNameEmptyName);
            }
            GeneralName::DnsName(" ") => out.insert(Finding::AltNameDnsSpace),
            _ => {}
        }
    }
}
