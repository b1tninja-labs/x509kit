# The profile lint (`x509kit::profile`)

`profile::lint(&Certificate)` (and `lint_with(&Certificate, &Policy)`, which decodes the extensions under the policy the
certificate was read with) checks a certificate the reader accepted against what RFC 5280 asks of a conforming CA. It is
not part of reading: `read` never calls it, a finding is never an error, and a certificate with findings is still a
certificate. It is not trust either: `certpath` decides that. The result is `Findings`, a set of `Finding` kept in a `u64`,
so nothing is allocated and nothing can fail; each `Finding` has an id (`serial-too-long`), a `Requirement` (the text says
MUST or SHOULD) and the section it comes from (`Finding::anchor`). Whether a rule applies to a given use of a certificate
(a root, a cross certificate, a certificate for a device) is the caller's: the lint reports the departure and says how firm
the text is.

## What was read

These sections of RFC 5280 (PROPOSED STANDARD, current) were read through `primarysource` on 2026-12-04 for these
rules: 4.1.1.2, 4.1.2.1, 4.1.2.2, 4.1.2.5, 4.1.2.6, 4.1.2.8, 4.2 paragraphs 2 to 5, 4.2.1.1 (paragraphs 2 to 5), 4.2.1.2,
4.2.1.3, 4.2.1.5 (paragraph 5), 4.2.1.6, 4.2.1.8, 4.2.1.9, 4.2.1.10 (paragraph 3), 4.2.1.11 (paragraph 6), 4.2.1.12
(paragraph 8), 4.2.1.13 (paragraph 1), 4.2.1.14, 4.2.1.15, 4.2.2.1 and 4.2.2.2. 4.1.2.4 paragraph 10 was reached by
`rfc_grep` only. The errata of 4.2.1.1 and 4.2.1.12 (verified: the "WWW" wording of the TLS key purposes, and the reading of
"or" for serverAuth) touch nothing the lint checks. The documents that update RFC 5280 were checked and change none of these
rules: `rfc_info` shows RFC 9618 (policy validation algorithm), RFC 10007 (the key usage check in CRL validation, a validator
rule), RFC 6818 (DisplayText encodings), RFC 8398, 8399 (obsolete), 9549, 9598 (names), 9608 (noRevAvail) and 9925 (unsigned
certificates). From their abstracts and, for RFC 6818, 9549, 9598, 9608 and 9925, the sections read for other rows
(`docs/sources.md`), none alters the criticality, serial, unique identifier, version or key usage text; RFC 9608 adds the
noRevAvail rules of the last three rows (read: §2 paragraphs 3 and 4, §3). RFC 9549, 9598 and 9925 add name and algorithm
forms and no profile rule the lint checks.

## The rules

| Finding | Text | Notes |
|---|---|---|
| `serial-too-long` | 4.1.2.2 ¶2: CAs MUST NOT use more than 20 octets | The count is the contents octets of the INTEGER as encoded, so a positive 20-octet value with the top bit set (one pad octet) is 21 and is reported; the text does not say which way it counts |
| `serial-not-positive` | 4.1.2.2 ¶1: MUST be a positive integer; ¶3 calls zero and negative values non-conforming | Zero is `00`; negative is a set top bit |
| `unique-identifiers-present` | 4.1.2.8: CAs MUST NOT generate them | The reader refuses them in v1 (4.1.2.8 MUST NOT appear) and accepts them in v2 and v3 |
| `validity-time-encoding` | 4.1.2.5 ¶2: UTCTime through 2049, GeneralizedTime from 2050, MUST | `Time::uses_profile_alternative`; either field |
| `signature-algorithm-parameters` | 4.1.1.2 and the RFC of the algorithm | `SignatureAlgorithm::from_identifier`: the table of `algorithms.md` (RFC 3279, 4055, 5758, 8017, 8410, 8692, 9881). Unknown algorithms are not judged. The inner and outer identifiers being equal is the reader's rule |
| `legacy-string-in-subject`, `legacy-string-in-issuer` | 4.1.2.6 ¶4 and ¶7: TeletexString, BMPString and UniversalString SHOULD NOT be used for new subjects; 4.1.2.4 ¶10 for the issuer (grep only) | Advisory: the text allows them where the name was already established (¶5, ¶7), which a lint cannot know |
| `malformed-extension` | 4.2 ¶2 and the A.2 types | An extension the reader returns unparsed, or whose value the typed decoder refuses. The rules that need that extension are silent |
| `ca-subject-empty` | 4.1.2.6 ¶1: a CA's subject MUST be non-empty | "CA" is basicConstraints with cA TRUE |
| `empty-subject-without-alt-name`, `empty-subject-alt-name-not-critical` | 4.1.2.6 ¶1, 4.2.1.6 ¶3: an empty subject needs a critical subjectAltName | |
| `alt-name-critical-with-subject` | 4.2.1.6 ¶3: SHOULD be non-critical with a non-empty subject | |
| `alt-name-empty-name` | 4.2.1.6 ¶12: no empty GeneralName | rfc822Name, dNSName, URI; other alternatives are not strings |
| `alt-name-dns-space` | 4.2.1.6 ¶6: a dNSName of one space MUST NOT be used | |
| `basic-constraints-not-critical` | 4.2.1.9 ¶4: MUST be critical in CA certificates whose key validates certificate signatures | A CA with keyUsage lacking keyCertSign (a CRL signer, for example) may be either way (¶4, "MAY"), so it is not reported; a CA with no keyUsage is reported |
| `key-cert-sign-without-ca` | 4.2.1.3 ¶11 and 4.2.1.9 ¶2: keyCertSign needs cA | An absent basicConstraints counts as cA not asserted |
| `path-len-without-ca`, `path-len-without-key-cert-sign` | 4.2.1.9 ¶5: MUST NOT include pathLenConstraint unless cA and keyCertSign | ¶3 says the field is meaningful when keyUsage, "if present", asserts keyCertSign; ¶5 is the stricter text and is the one used, so an absent keyUsage is reported as well |
| `ca-without-key-usage` | 4.2.1.3 ¶2: keyUsage MUST be in certificates whose key validates certificates or CRLs | Approximated by cA TRUE |
| `key-usage-not-critical` | 4.2.1.3 ¶2: SHOULD be critical when present | |
| `ca-without-subject-key-identifier` | 4.2.1.2 ¶2: MUST be in all CA certificates (basicConstraints with cA TRUE) | |
| `end-entity-without-subject-key-identifier` | 4.2.1.2 ¶7: SHOULD be in end entity certificates | |
| `missing-authority-key-identifier` | 4.2.1.1 ¶2: keyIdentifier MUST be included, except in a self-signed certificate | "Self-signed" means signed with its own key, which cannot be checked here; identical issuer and subject encodings (self-issued) stand in for it |
| `authority-key-identifier-critical`, `subject-key-identifier-critical` | 4.2.1.1 ¶5, 4.2.1.2 ¶10: MUST be non-critical | |
| `name-constraints-not-critical` | 4.2.1.10 ¶3: MUST be critical | |
| `policy-constraints-not-critical`, `inhibit-any-policy-not-critical` | 4.2.1.11 ¶6, 4.2.1.14 ¶2: MUST be critical | |
| `policy-mappings-not-critical` | 4.2.1.5 ¶5: SHOULD be critical | |
| `subject-directory-attributes-critical`, `authority-info-access-critical`, `subject-info-access-critical`, `freshest-crl-critical` | 4.2.1.8 ¶1, 4.2.2.1 ¶1, 4.2.2.2 ¶1, 4.2.1.15 ¶1: MUST be non-critical | |
| `crl-distribution-points-critical` | 4.2.1.13 ¶1: SHOULD be non-critical | |
| `any-extended-key-usage-critical` | 4.2.1.12 ¶8: SHOULD NOT be critical when anyExtendedKeyUsage is present | |
| `no-rev-avail-critical` | RFC 9608 2 ¶3: MUST be non-critical | RFC 9608 updates RFC 5280 and adds the extension |
| `no-rev-avail-in-ca` | RFC 9608 3 ¶1 and ¶2: a certificate with noRevAvail MUST NOT have cA TRUE | |
| `no-rev-avail-with-revocation-info` | RFC 9608 3 ¶2: MUST NOT also carry cRLDistributionPoints, freshestCRL or an AIA with an id-ad-ocsp method | An AIA that names only caIssuers is allowed |

## What it leaves out

Rules that need a second certificate (the issuer's name and key identifier equal to this one's; a CA's subject matching
the issuer field of what it issued; the subject DN being unique per CA), the content rules of names (rfc822Name as a
Mailbox, dNSName preferred syntax, URI syntax, internationalized forms of 7.2 to 7.5), the 4.1.2.6 ¶4 rule for
DirectoryString alternatives (the lint reports the three legacy types only), `notAfter` 99991231235959Z (4.1.2.5 ¶5, a
SHOULD about a use), key usage bits against the key type (RFC 3279, 4055: algorithm text, not 5280), extended key usage
against key usage (4.2.1.12 ¶9), the certificate policies extension's criticality (4.2.1.4 does not fix it), the version
SHOULDs of 4.1.2.1 (which the reader already enforces where they are MUSTs), and whether an unrecognised critical
extension is present (4.2 ¶1 is a validator's). The rules are not a CA/Browser Forum baseline and take nothing from one.

## Evidence

`tests/profile.rs` has, for every rule, a case that breaks it and the nearest case that does not, written with the DER
writer of `tests/common`; the clean end entity and CA have no finding. `names_more::profile_lint` fixes the findings of
the 40 real certificates of `tests/data/real` (32 have none; the others: 09 is a 1997 CA with a non-critical
basicConstraints, a non-critical keyUsage, no key identifiers; 10 has no subject key identifier; 11 and 13 have no
keyUsage and no subject key identifier; 12 has serial `00`; 20 and 33 a non-critical keyUsage; 23 a GeneralizedTime for
2046). OpenSSL 3.5.6 was asked once about two of them: `openssl x509 -serial -dates` printed `serial=00` for 12 and a
notAfter of Oct 6 2046 for 23, which `asn1parse` shows as a GeneralizedTime. `docs/notes/mutations-profile.md` records the
mutants.
