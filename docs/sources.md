# x509kit sources: the specification spine

Started 2026-12-04. Every RFC entry came through the `primarysource` tools (`rfc_info`, `rfc_read`, `rfc_grep`,
`rfc_errata`, `rfc_cite`). States:

- **Read**: the text was read with `rfc_read`; the `cite:` label that `rfc_cite` (style `short`) returned is given
  (it returned the label only, with no span hash).
- **Grep**: `rfc_grep` returned the matching paragraphs, which were read; the rest of the section was not.
- **Status**: `rfc_info` confirmed title, status and the updates graph, nothing more.
- **Unread / unverified**: named as an intended source, or a claim ported from berkit's notes that no tool confirmed.

Nothing here quotes a specification. `tests/docs_sync.rs` fails when an RFC named in the matrix has no entry here.

## The certificate spine

| Document | Used for | State |
|---|---|---|
| RFC 5280, Internet X.509 PKI Certificate and CRL Profile (2008-05, PROPOSED STANDARD, **current**) | Every structure and object identifier | **Status:** obsoletes RFC 3280, 4325, 4630; updated by RFC 10007, 6818, 8398 (obsolete), 8399 (obsolete), 9549, 9598, 9608, 9618, 9925. `rfc_errata`: 7 verified, none touches a structure used here (4.2.1.4 type-name case, 4.2.1.12 and 6.1 wording, 6.1.5 text, 7.1 link, 3.5). **Read:** §4.1.2.7 (lines 1401-1410, 2026-12-04, key requests; says the algorithm identifiers and key encodings are in RFC 3279, 4055, 4491), §A.1 (`RFC 5280 §A.1 "Explicitly Tagged Module, 1988 Syntax"`), §A.2 (`RFC 5280 §A.2 "Implicitly Tagged Module, 1988 Syntax"`), §4.1.2.5 with 4.1.2.5.1 and 4.1.2.5.2 (`RFC 5280 §4.1.2.5 "Validity"`), §4.2.1.9 (`RFC 5280 §4.2.1.9 "Basic Constraints"`), §4.2.1.3 (`RFC 5280 §4.2.1.3 "Key Usage"`), §C introduction (lines 7717-7762), §C.1 (`RFC 5280 §C.1 "RSA Self-Signed Certificate"`). **Grep:** §4.2 paragraph 2 (one instance per extension), §4.2.1.1 (keyIdentifier), §4.2.1.6 paragraphs 3, 5, 12 (iPAddress 4 or 16 octets, non-empty), §4.2.1.10 paragraphs 3 and 5 (one subtree list present; minimum 0, maximum absent), §7.1 (no mention of RFC 4514 or RFC 2253), whole-document search for RFC 4514 (informative reference 11.2 and Appendix C paragraph 7). **Unread:** §4.1.2.1 to §4.1.2.4, §4.1.2.6, §4.1.2.8 and §4.1.2.9 text, §4.2.1.2, 4.2.1.4, 4.2.1.5, 4.2.1.7, 4.2.1.8, 4.2.1.11 to 4.2.1.14, 4.2.2, §5, §7, Appendix C.2 to C.4 |
| RFC 4514, LDAP: String Representation of Distinguished Names (2006-06, PROPOSED STANDARD, current) | The display renderer | **Status:** obsoletes RFC 2253; errata: 1 verified (editorial, "an number sign" in 2.4), 1 held. **Read:** §2 (`RFC 4514 §2 "Converting DistinguishedName from ASN.1 to a String"`), §2.4 paragraphs 1 to 11 again on 2026-12-04 for the public escaper (lines 197-255; null, leading space or `#`, trailing space and the seven characters need escaping; each octet of an escaped character is `\` and two hex digits; "other characters may be escaped"), `rfc_errata`: eid 7229 verified, editorial ("an number sign"), §3 paragraphs 15 to 17 (the table of recognized names, `RFC 4514§3¶16`). **Unread:** §3 grammar, §4 examples, §5 |
| RFC 3279, Algorithms and Identifiers (2002-05, PROPOSED STANDARD, current) | rsaEncryption, id-ecPublicKey, signature identifiers | **Grep and read:** lines 705-724 (the ansi-X9-62 arc and id-ecPublicKey; `rfc_cite` labels the surrounding section `RFC 3279 §2.3.4 "KEA Public Keys"`, which does not match the text read there, so section numbers of this document are not trusted) and the identifier lines for rsaEncryption and the md2, md5, sha1 with RSA identifiers. **Read (2026-12-04):** §2.3.1 "RSA Keys" (lines 410-471, `rfc_read` ref `RFC3279§2.3.1`: rsaEncryption parameters MUST have ASN.1 type NULL; the RSA public key MUST be encoded as RSAPublicKey and its DER encoding is the BIT STRING value), though the cite label problem above remains for the ec arc. **Unread:** DSA, other parameters |
| RFC 5480, Elliptic Curve Cryptography SPKI (2009-03, PROPOSED STANDARD, current) | id-ecPublicKey, named curves | **Status:** 2 verified errata (not read). **Read:** §2.1.1 (`RFC 5480 §2.1.1 "Unrestricted Algorithm Identifier and Parameters"`), lines 290-322 (secp256r1, secp384r1, secp521r1 and the others' identifiers). **Read (2026-12-04):** §2.1 (lines 161-354), §2.1.1 (id-ecPublicKey parameters MUST always be present; ECParameters is the namedCurve CHOICE, implicitCurve and specifiedCurve MUST NOT be used in PKIX; absent parameters: clients MUST reject), §2.1.1.1 (all fifteen curve identifiers; the table holds three), §2.2 (lines 355-381: ECPoint is an OCTET STRING mapped to the BIT STRING, first octet 04 uncompressed, 02 or 03 compressed, hybrid form MUST NOT be used, any other first octet MUST be rejected). **Unread:** SEC1 itself (the compressed-point meaning of 02 and 03, point validation), §3 and later |
| RFC 5758, DSA and ECDSA with SHA-2 (2010-01, PROPOSED STANDARD, current) | ecdsa-with-SHA224 to SHA512 | **Status:** updates RFC 3279. **Read:** §3.2 (`RFC 5758 §3.2 "ECDSA Signature Algorithm"`), including that the parameters are omitted |
| RFC 7468, Textual Encodings of PKIX, PKCS, and CMS Structures (2015-04, PROPOSED STANDARD, current) | The `PUBLIC KEY` label, the input of the stand-alone SPKI reader | **Status:** `rfc_info` (1 verified erratum, not on §13). **Read:** §13 (lines 748-762: the encoded data MUST be a BER, DER preferred, `SubjectPublicKeyInfo`; Figure 15 is a secp384r1 key, used as a test vector). This crate reads DER only: a BER-only public key is an error. **Unread:** the rest |
| RFC 8017, PKCS #1 v2.2 (2016-11, INFORMATIONAL, current) | The pkcs-1 arc, RSA signature identifiers, RSASSA-PSS and MGF1 identifiers | **Read:** appendix C (`RFC 8017 §Appendix C "ASN.1 Module"`, lines 3866-3935). **Read (2026-12-04):** A.1 (lines 3030-3198: rsaEncryption parameters SHALL be NULL), A.1.1 (lines 3047-3084: `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`, no sign or size rule stated; positivity is this crate's rule). **Unread:** A.2.3 (PSS parameters) |
| RFC 8410, Algorithm Identifiers for Ed25519, Ed448, X25519 and X448 (current) | The four identifiers | **Grep:** §3 lines 211-214 (`RFC 8410 §3 "Curve25519 and Curve448 Algorithm Identifiers"`). **Unread:** the parameter and key-length rules |
| RFC 6818, Updates to the X.509 PKI Profile (2013-01, current) | explicitText encodings of the user notice qualifier | **Status:** updates RFC 5280; 1 verified erratum (eid 9264, editorial, §6 section numbers). **Read (2026-12-05):** §3 (`RFC 6818 §3 "Update to RFC 5280, Section 4.2.1.4: "Certificate Policies""`): CAs SHOULD use UTF8String; VisibleString and BMPString are acceptable but less preferred; CAs MUST NOT use IA5String; this changes what a CA writes, not what the ASN.1 allows, so `DisplayText` keeps all four. **Unread:** §2, §4 to §8 |
| RFC 9549, Internationalization Updates to RFC 5280 (2024-03, current) | dNSName and email name forms | **Status:** updates RFC 5280, obsoletes RFC 8399; 1 erratum on file, 0 verified. **Read (2026-12-05):** §2 (lines 140-333, `RFC 9549 lines 140-333`): replacement text for RFC 5280 §7.2 to §7.5; IDNs appear as A-labels in the IA5String `dNSName`, an email address with a non-ASCII local part goes in `SmtpUTF8Mailbox`; no ASN.1 is defined. **Unread:** §1, §3 |
| RFC 9598, Internationalized Email Addresses in X.509 Certificates (2024-05, current) | `SmtpUTF8Mailbox` | **Status:** updates RFC 5280, obsoletes RFC 8398; no errata. **Read (2026-12-05):** §3 (`RFC 9598 §3 "Name Definitions"`: `id-on-SmtpUTF8Mailbox` is `{ id-on 9 }`, UTF8String SIZE (1..MAX), no BOM), Appendix A (`RFC 9598 §Appendix A "ASN.1 Module"`: `id-on` is `{ id-pkix 8 }`, so 1.3.6.1.5.5.7.8.9), Appendix B (the 45-octet otherName example, used as a test vector). **Unread:** §4 to §8 (IDNA, matching, name constraints) |
| RFC 9618, Updates to X.509 Policy Validation (2024-08, current) | A validator's concern (`certpath`); named for completeness | **Status:** updates RFC 5280. Not read |
| RFC 9608, No Revocation Available (2024-06, current) | noRevAvail | **Status:** updates RFC 5280; 1 erratum on file, 0 verified. **Read (2026-12-05):** §2 to §5 (`RFC 9608 lines 166-265`: `id-ce-noRevAvail` is `{ id-ce 56 }`, syntax NULL, `0500` in DER, non-critical, not in a CA certificate; §3 lists the extensions it must not accompany; §5 the module). **Unread:** §6 |
| RFC 9925, Unsigned X.509 Certificates (2026-02, current) | id-alg-unsigned and the placeholder issuer | **Status:** updates RFC 5280; no errata. **Read (2026-12-05):** §3 and §4 (`RFC 9925 lines 131-255`: `id-alg-unsigned` is `{1 3 6 1 5 5 7 6 36}`, parameters MUST be omitted, signatureValue a zero-length BIT STRING, placeholder issuer `id-rdna-unsigned` `{1 3 6 1 5 5 7 25 1}` with a zero-length UTF8String, `1.3.6.1.5.5.7.25.1=#0C00` in RFC 4514 text), Appendix A (`RFC 9925 lines 418-463`). **Unread:** §1, §5, §6 |
| RFC 8398 and RFC 8399 (2018-05) | none | **OBSOLETE** (by RFC 9598 and RFC 9549). Never cite |
| RFC 3174, US Secure Hash Algorithm 1 (SHA1) (2001-09) and RFC 6234 (which updates it) | The row-id hash in `tests/roadmap_rows.rs` | The test was copied verbatim from `certpath`, whose sources record RFC 3174 §4 to §6.1 and §7.3 as read; **this work did not re-read them.** The RFC 3174 §7.3 vectors pass. RFC 6234: status only (by certpath) |

## ITU-T

| Document | State |
|---|---|
| X.680 (02/2021) and X.690 (02/2021) | `itu_read` failed on 2026-12-04: "the index ... has schema version 1; this primarysource reads version 2". **Nothing was read.** Clause numbers in code comments and in the matrix (X.690 §10.1, §10.2, §11.2.2, §11.5, §11.6, §8.14.3; X.680 §31.2.7) are ported from berkit's own notes and are **unverified** here. The behaviour they describe was checked against OpenSSL output and berkit's tests instead: an encoded DEFAULT FALSE, the SET OF ordering of whole encodings, the explicit tag on the `Name` choice in `directoryName`, and a named bit list without trailing zero bits |

## Read for the M4 extensions

Read through `rfc_read` on 2026-12-05 for `src/extvals_more.rs`; the `cite:` labels `rfc_cite` returned are given. RFC 5280 is
read in full for each section named, beyond the earlier entry above.

| Section | Used for |
|---|---|
| RFC 5280 §A.2 (`RFC 5280 §A.2 "Implicitly Tagged Module, 1988 Syntax"`) | `PolicyMappings`, `PolicyConstraints`, `SkipCerts`, `InhibitAnyPolicy`, `PrivateKeyUsagePeriod`, `SubjectDirectoryAttributes`, `CPSuri`, `UserNotice`, `NoticeReference`, `DisplayText`, `SubjectInfoAccessSyntax`, `FreshestCRL` |
| RFC 5280 §A.1 (`Attribute`, paragraph 19) | `values SET OF AttributeValue`, "at least one value is required" |
| RFC 5280 §4.2.1.4 (`RFC 5280 §4.2.1.4 "Certificate Policies"`), erratum 3579 editorial | the qualifiers, `explicitText` (paragraphs 8 to 12) |
| RFC 5280 §4.2.1.5 (`RFC 5280 §4.2.1.5 "Policy Mappings"`) | the pair, no mapping to or from anyPolicy (a validator's rule) |
| RFC 5280 §4.2.1.8 (`RFC 5280 §4.2.1.8 "Subject Directory Attributes"`) | the extension |
| RFC 5280 §4.2.1.11 (`RFC 5280 §4.2.1.11 "Policy Constraints"`) | an empty sequence is not issued (paragraph 5) |
| RFC 5280 §4.2.1.14 (`RFC 5280 §4.2.1.14 "Inhibit anyPolicy"`) | `SkipCerts` |
| RFC 5280 §4.2.1.15, §4.2.2.2 (`RFC 5280 §4.2.1.15 "Freshest CRL (a.k.a. Delta CRL Distribution Point)"`, `RFC 5280 §4.2.2.2 "Subject Information Access"`) | the same types as cRLDistributionPoints and authorityInfoAccess |
| RFC 5280 §1 paragraph 11 | privateKeyUsagePeriod is neither deprecated nor recommended for the Internet PKI |

## Other sources

| Source | Used for |
|---|---|
| OpenSSL 3.5.6 (Git for Windows, `C:\Program Files\Git\usr\bin\openssl.exe`) | An oracle only, never a source of protocol facts: `docs/notes/oracles.md` labels every fixture |
| Python `calendar.timegm` | Expected Unix times in `tests/time.rs` |
