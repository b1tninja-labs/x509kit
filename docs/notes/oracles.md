# Oracles and fixtures

OpenSSL 3.5.6 (Git for Windows, `C:\Program Files\Git\usr\bin\openssl.exe`) was used once, as an oracle only: it produced
the certificates below and its text output was captured next to each (`<name>.txt` is `openssl x509 -text -noout`,
`<name>.names.txt` is `-subject -issuer -dates -serial -nameopt RFC2253`). Keys were throwaway and discarded; the
certificates are self-signed. No protocol fact was taken from OpenSSL.

| Fixture | Made with | Purpose |
|---|---|---|
| `ec_full.der` (1124 octets) | `req -x509`, P-256, config with 15 extensions: basicConstraints, keyUsage, extKeyUsage, SAN with all alternatives but x400 and EDI, SKI, AKI (keyid and issuer), nameConstraints, certificatePolicies (CPS and userNotice), policyMappings, policyConstraints, inhibitAnyPolicy, CRLDP, AIA, two private extensions (one critical) | every decoder |
| `multi.der`, `multi2.der` | `-subj '/C=US/OU=Unit+CN=Multi/O=Org'` and `'/C=US/CN=Long Common Name Here+OU=U/O=Org'` | multi-valued RDN |
| `ed25519.der`, `rsa1024.der`, `gentime.der` (P-384, notAfter 2051), `utf8.der` | `req -x509` | key kinds, GeneralizedTime, escapes |
| `rfc5280_c1.der` (578 octets) | **not OpenSSL**: rebuilt from the annotated hex dump of RFC 5280 C.1 (read through `rfc_read`): every length, the modulus, exponent and signature are in the dump; the result has the dump's 578 octets and its offsets (tbs at 4, spki at 201, extensions at 363) | the RFC example |
| `real/*.der` (40) and `real_v1_10.der` | copied from `berkit/crates/berkit/tests/data/real` (public CA certificates, the same files berkit tests against); `real_v1_10.der` is a copy of `10.der`, a v1 certificate | real-world |

## Findings

- **The SET OF observation did not reproduce.** The tlskit-der work observed `OU=Unit+CN=...` written "in input order, not DER
  SET OF order (CN `55 04 03` sorts before OU `55 04 0b`)" and concluded x509read did not check the order. DER orders whole
  encodings (the `SEQUENCE` header first, then the length, then the type arcs), so the attribute with the shorter encoding
  sorts first whatever its type arcs. In `multi.der` OU=Unit (encoding 11 octets) precedes CN=Multi (12); in `multi2.der`
  OU=U precedes CN=Long Common Name Here although the input order was the reverse: OpenSSL 3.5.6 sorted. Both read strict.
  (OpenSSL's own RFC 2253 text prints the multi-valued RDN the other way round, which RFC 4514 §2.2 allows.) The unordered
  case is tested with synthetic certificates (`tests/names.rs`).
- **Non-ASCII subject.** Git Bash on Windows re-encoded an `ë` passed on the command line; `-utf8` with the bytes built by
  `printf` fixed it (`utf8.der`). OpenSSL's RFC 2253 text writes non-ASCII as hex escapes; this crate prints the character.
- Epoch seconds in `tests/reader.rs` and `tests/time.rs` come from Python's `calendar.timegm`.

## ext_more.der (M4 extensions)

`ext_more.der` (807 octets, `ext_more.txt` is `openssl x509 -text -noout`): `req -x509`, P-256, throwaway key, OpenSSL 3.5.6, made with a
config naming subjectInfoAccess, freshestCRL, noRevAvail (`DER:0500`), privateKeyUsagePeriod and subjectDirectoryAttributes
(hand-written DER, arbitrary attribute type 1.2.3.77, since OpenSSL has no value syntax for them), a SAN with an
`otherName` of 1.3.6.1.5.5.7.8.9 (the text `u+533Bu+751F@xn--pss25c.example.com` as UTF8String, the RFC 9598 appendix B spelling, not the
two characters), a `dNSName` in A-label form and an rfc822Name, and certificatePolicies with a CPS qualifier and a user notice
with organization, numbers 1, 2, 300 and explicit text. Findings: OpenSSL wrote the organization and the explicit text as
VisibleString (RFC 6818 §3: acceptable, less preferred than UTF8String; `ec_full.der` too); it parsed the hand-written DER of the
two extensions it has no config syntax for only as octets, so a first version of the privateKeyUsagePeriod value with a wrong length octet
was made into a certificate without complaint (noticed by hand and rebuilt). The values compared are the ones `-text` prints.
`oid_oracle.tsv` has four more rows: `id-ce-noRevAvail` and `id-on-SmtpUTF8Mailbox` are named by OpenSSL; `id-alg-unsigned` and
`id-rdna-unsigned` are not in OpenSSL 3.5.6 (it prints the dotted arcs), so their column says so.

## OID table cross-check

`tests/data/oid_oracle.tsv` lists, for each table entry (82 at first, 86 with M4), the dotted arcs, this crate's name, and the name
`openssl asn1parse -genstr OID:<dotted>` printed (OpenSSL 3.5.6). OpenSSL's own table knows every one of the first 82 arcs
and names the same object (19 names are spelt identically; the rest differ in style, for example `X509v3 Key Usage` for
`id-ce-keyUsage`, `prime256v1` for `secp256r1`, `ED25519` for `id-Ed25519`); this was compared by eye once. The arcs were
read from the RFC text, not from OpenSSL. `oids::every_entry_matches_the_captured_openssl_name` fails when an arc changes.
Limit: the check is independent only for the arcs OpenSSL registers (all of them here); a transposed pair of arcs that
OpenSSL also registers with a different name would be seen only by the eye comparison.

## CRL fixtures (2026-12-04)

OpenSSL 3.5.6 `ca -gencrl` with a throwaway P-256 CA (`C=US, O=Oracle CA, CN=CRL Oracle Root`, key discarded) and a small config
(`default_crl_days`, `crl_extensions` section, a hand-written `index.txt` of revoked serials). Oracle only: no protocol fact came from
OpenSSL. `<name>.txt` is `openssl crl -text -noout` of the file. The index lines use OpenSSL's own syntax
(`R<TAB>expiry<TAB>revdate[,reason[,extra]]<TAB>serial<TAB>unknown<TAB>subject`; `keyTime,<time>` and `CAkeyTime,<time>` give the
invalidityDate, `holdInstruction,<oid>` gives holdInstructionCode); `-crl_lastupdate` and `-crl_nextupdate` fixed the times, and
`crlnumber` held the number (two hex digits per octet).

| Fixture | Made with | Purpose |
|---|---|---|
| `crl_full.der` (707 octets) | crl_extensions: authorityKeyIdentifier keyid:always, issuerAltName issuer:copy, freshestCRL URI; 9 entries: keyCompromise with invalidityDate, CACompromise with invalidityDate, affiliationChanged, certificateHold with holdInstructionCode 2.2.840.10040.2.2, no extension, removeFromCRL, superseded, cessationOfOperation, unspecified; serials `00`, `0A`..`7F`, `0100`, `FF00112233445566778899` (a high-bit serial that needs a pad octet) | every entry extension, four CRL extensions, the serial forms |
| `crl_gen.der` | the same index with thisUpdate 2051-01-01 and nextUpdate 2051-02-01 | `GeneralizedTime` for thisUpdate and nextUpdate, CRL number 4097 |
| `crl_delta.der` | `issuingDistributionPoint = critical,@idp` (fullname URI, onlyuser, onlysomereasons keyCompromise,CACompromise) and `2.5.29.27 = critical,DER:020105` (deltaCRLIndicator 5, written as raw DER because OpenSSL has no keyword for it), CRL number 2 | IDP, delta indicator, criticality |
| `crl_idp_ca.der` | an empty index and an IDP of `indirectCRL` and `onlyCA` | no revokedCertificates field, two flags |
| `crl_empty.der` | an empty index, the `crl_full` extensions | the same |
| `crl_noext.der` | two entries without reasons and no crl_extensions section and no crlnumber | no crlExtensions and no entry extensions (OpenSSL still writes `version` v2) |
| `rfc5280_c4.der` (356 octets) | **not OpenSSL**: rebuilt from the annotated hex dump of RFC 5280 C.4 (read through `rfc_read`) by a script kept outside the repository; every length, the 20-octet key identifier and the 128-octet signature are in the dump; the result has the dump's 356 octets and its offsets (tbsCertList at 4, thisUpdate at 94, nextUpdate at 109, revoked list at 124, `[0]` at 160, signatureAlgorithm at 209, signature at 224); `openssl crl -text` reads it and prints the values of the prose (number 12, serial 18, keyCompromise, 2004-11-19 15:57:03, 2005-02-05 and 02-06 at 12:00:00) | the RFC example |

What the comparison covers (`crl::crl_fixtures_and_oracles`): for each OpenSSL CRL, the issuer, both update times in OpenSSL's text
form, the CRL number in decimal, the authority key identifier, and for every entry its serial (hex), revocation date, reason,
invalidity date and hold instruction. What it does not: OpenSSL cannot write an absent version, a certificateIssuer entry
extension, a reason code of 9 or 10, or an invalidity date on an entry that has no keyTime, so those are tested with DER built in
`tests/crl.rs`. Limit: the OpenSSL text for the `rfc5280_c4.der` is not stored; the test compares the values of the RFC prose.
The signature of every CRL was not verified (this crate does not check signatures).
