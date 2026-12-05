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

## Algorithm fixtures (`tests/data/alg_*.der` and `.txt`, 2026-12-04)

OpenSSL 3.5.6 again as oracle only; throwaway keys, self-signed (or, for X25519 and X448, a certificate for the generated public
key signed with an Ed25519 key through `x509 -new -force_pubkey`). `<name>.txt` is `openssl x509 -inform DER -text -noout`.
Tests compare this crate's decode with the printed hash, mask, salt, curve, key bits and `pub:`, `P:`, `Q:`, `G:` blocks.

| Fixture | Made with |
|---|---|
| `alg_ec_<curve>.der` (15) | `ecparam -name <curve> -genkey`, `req -x509 -sha256`: prime192v1, secp224r1, sect163k1, sect163r2, sect233k1, sect233r1, sect283k1, sect283r1, sect409k1, sect409r1, sect571k1, sect571r1, prime256v1, secp384r1, secp521r1 |
| `alg_ecdsa_sha1/224/384/512.der` | P-521 key, `-sha1` etc.; `alg_ecdsa_sha3.der` with `-sha3-256` (an identifier no RFC read here names: kept raw) |
| `alg_ed25519`, `alg_ed448`, `alg_x25519`, `alg_x448`, `alg_mldsa44` | `req -x509 -newkey ED25519 / genpkey ED448 / ML-DSA-44`; X25519 and X448 as above |
| `alg_rsa_md5/sha1/sha224/sha256/sha384/sha512.der` | 2048-bit RSA, `req -x509 -<hash>` |
| `alg_rsa_pss_sig.der` | the same RSA key, `-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256` (PSS signature, `rsaEncryption` key) |
| `alg_pss_sha256.der`, `alg_pss_sha384_mgf256.der`, `alg_pss_plain.der` | `genpkey -algorithm RSA-PSS` with `rsa_pss_keygen_md`, `rsa_pss_keygen_mgf1_md`, `rsa_pss_keygen_saltlen` (sha256/sha256/32; sha384/sha256/48; none: no key restrictions) |
| `alg_dsa_sha1/224/256.der` | `genpkey -genparam -algorithm DSA` (2048-bit p, 256-bit q), `req -x509 -<hash>` |

Findings: OpenSSL prints `Public-Key: (N bit)` as the bit length of the group order, so K-233 shows 232 (the test allows
three bits below the field size and requires equality for the prime curves). OpenSSL signs with `md5WithRSAEncryption` when asked.
The RFC 8410 10.1 key and 10.2 certificate are decoded from the base64 in the RFC text (not OpenSSL).
