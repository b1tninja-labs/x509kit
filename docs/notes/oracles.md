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

## OID table cross-check

`tests/data/oid_oracle.tsv` lists, for each of the 82 table entries, the dotted arcs, this crate's name, and the name
`openssl asn1parse -genstr OID:<dotted>` printed (OpenSSL 3.5.6). OpenSSL's own table knows every one of the 82 arcs
and names the same object (19 names are spelt identically; the rest differ in style, for example `X509v3 Key Usage` for
`id-ce-keyUsage`, `prime256v1` for `secp256r1`, `ED25519` for `id-Ed25519`); this was compared by eye once. The arcs were
read from the RFC text, not from OpenSSL. `oids::every_entry_matches_the_captured_openssl_name` fails when an arc changes.
Limit: the check is independent only for the arcs OpenSSL registers (all of them here); a transposed pair of arcs that
OpenSSL also registers with a different name would be seen only by the eye comparison.
