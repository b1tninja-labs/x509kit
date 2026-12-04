# x509kit roadmap: the obligation matrix and the open decisions

Written 2026-12-04. `x509kit` is a Rust library crate, a first-party X.509 certificate reader with typed extensions
(RFC 5280 structures), built on the sibling crate `berkit`: no I/O, no allocation, no third-party dependency. It reads
and displays; it never decides trust (that is `certpath`'s work). `PLAN.md` holds the scope. Rows are `Status |
Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust projects, as in `tlskit` and `certpath`.
`tests/roadmap_rows.rs` enforces that every row names a test that exists.

Status:

- `[ok]` the named tests exist and pass.
- `[open]` not built; the named test is an `#[ignore = "not implemented: ..."]` stub under `tests/`. Fill the stub in
  when the row is built; never delete it.

Status as of this revision: the certificate reader, the typed extension decoders, the RFC 4514 display helpers and the
object identifier table are built (M0 to M3, every row `[ok]`); the algorithm key encodings, the CRL reader, the
remaining extensions, the profile lint and the release rows are stubs (M4 to M8).

## Row identity

`projecthub` derives a row's id from its Obligation cell: the words are the lower-cased runs of `[a-z0-9]`; the id is
the first six words (cut at 40 characters) followed by six hex digits of the SHA-1 of the first 80 characters of the
words joined by single spaces. `tests/roadmap_rows.rs` computes the same id with a std-only SHA-1 of its own and requires
it to be unique. The start of an Obligation is therefore its name: do not reword the first 80 normalised characters of
a row that has an issue; edit after them. When a row is partly built, leave the open row's start alone and put the
finished slice in a new `[ok]` row. A cell must not contain an unescaped `|` (write `\|`), and an `[ok]` row must name a
test. `docs/notes/roadmap-rows.md` records what the check reads and what it does not.

## Obligations

Rows are grouped by milestone; each row is one obligation with its anchor (a specification section) and its test, and its
dependencies are written at the end of the Obligation cell as `Depends on:` followed by test names. Dependencies may point
to an earlier milestone, never a later one (`tests/roadmap_rows.rs` checks this).

Anchor convention: "(read)" after a section means its text was read through `primarysource` on 2026-12-04 and
`docs/sources.md` gives the `cite:` label; "(grep)" means only matching paragraphs were read; "(outline only)" means the
number was listed or inferred and the text is unread, so the implementer reads it first; "(status only)" means `rfc_info`
was the only call; "(unverified)" means a claim ported from berkit's notes that could not be re-read (the ITU index was
unreadable during this work). Nothing in the matrix is from memory.

## Decisions

- **D1 version policy.** Strict refuses an encoded v1 and any version integer beyond v3. `Policy::accept_any_version`
  accepts both. Open for the owner: whether a display tool should default to the lenient policy.
- **D2 SET OF order.** Strict refuses attributes of a multi-valued RDN out of DER order. `Policy::accept_unordered_set_of`
  accepts them. The reason this was raised (OpenSSL writing input order) did not reproduce; see `docs/notes/oracles.md`.
- **D3 encoded default critical.** Strict leaves the extension `Unparsed`. `Policy::accept_encoded_default_critical`
  parses it.
- **D4 no allocation.** The crate returns borrowed slices and iterators and renders through `core::fmt`; it uses no `alloc`
  at all, which is stronger than the owner's `no_std` plus `alloc`.
- **D5 name of the old crate.** The reader began as `berkit/crates/x509read` (untracked); `docs/notes/porting.md` records
  what changed. `certpath` and `tlskit-der` still name `x509read`; moving them is a one-line change each plus API
  differences listed in that note.

### M0 Spine

The matrix, its check, the sources and the build constraints. Nothing here reads a certificate.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The matrix check: every row of this table names a test that exists, open rows start with an ignored stub, row ids derived by the projecthub rule (computed with a std-only SHA-1 inside the test, copied verbatim from certpath's `tests/roadmap_rows.rs`) are unique, a test is named by one row, every Depends on entry names a test of the same or an earlier milestone, and every backticked path in an Anchor cell exists. Depends on: nothing. | RFC 3174 §4, §5, §6.1, §7.3 (read by the certpath work, not re-read here; the vectors pass); RFC 6234 (status only, updates RFC 3174); `docs/notes/roadmap-rows.md` | `roadmap_rows::roadmap_rows_match_the_test_suite`; `roadmap_rows::derived_id_matches_the_projecthub_rule`; `roadmap_rows::sha1_matches_the_rfc_3174_vectors`; `roadmap_rows::dependency_check_rejects_a_forward_edge`; `roadmap_rows::table_shape_problems_are_reported`; `roadmap_rows::names_a_test_follows_projecthub`; `roadmap_rows::every_row_parses` |
| [ok] | The crate is `no_std`, allocates nothing (no `alloc` crate, no owned collection or string in `src`), forbids `unsafe`, has no dependency but the sibling first-party `berkit`, and declares the MSRV (1.85) the same way in Cargo.toml, clippy.toml, docs/msrv.md and the CI workflow. Depends on: nothing. | `docs/msrv.md`; `docs/layout.md`; `.github/workflows/ci.yml` | `nostd::library_source_names_no_std_path`; `nostd::library_allocates_nothing`; `nostd::unsafe_is_forbidden_by_the_manifest_and_absent_from_the_source`; `nostd::msrv_is_declared_consistently`; `nostd::manifest_has_no_third_party_dependency` |
| [ok] | Every CI job that runs cargo checks `b1tninja-labs/berkit` out beside this repository (the manifest path is `../berkit/crates/berkit`), and AGENTS.md says a sibling checkout is required. Depends on: nothing. | `.github/workflows/ci.yml`; `AGENTS.md`; `docs/notes/dependencies.md` | `nostd::ci_checks_the_berkit_sibling_out_beside_the_repository` |
| [ok] | Every RFC named in an Anchor cell of this matrix has an entry in docs/sources.md, and every docs/notes file is listed in docs/layout.md. Depends on: nothing. | `docs/sources.md`; `docs/layout.md` | `docs_sync::every_rfc_in_the_matrix_is_in_sources`; `docs_sync::every_note_is_listed_in_layout` |

### M1 Certificate reader

The ported and hardened reader: framing, the fields of `TBSCertificate`, the three policy decisions, validity arithmetic, the key accessor, the extension list, fixtures and hostile input.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | One input is one DER certificate: empty, truncated and trailing octets are errors, indefinite length and non-minimal lengths fail because berkit's DER mode fails them, a non-SEQUENCE is refused, and every returned slice is a subslice of the input (nothing is copied or re-encoded). Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §A.1 (`Certificate`, read); X.690 §10.1 (unverified: the ITU index was unreadable); `docs/notes/porting.md` | `reader::empty_truncated_trailing_and_indefinite_inputs_are_refused`; `reader::every_returned_slice_borrows_from_the_input` |
| [ok] | Version: an absent `version` is v1, `[0] INTEGER` 1 and 2 are v2 and v3, an encoded v1(0) (the DEFAULT, X.690 §11.5) and any other integer are refused by the strict default. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §A.1 (`TBSCertificate`, `Version`, read); X.690 §11.5 (unverified) | `reader::version_absent_is_v1_and_v2_v3_are_read`; `reader::version_encoded_default_and_unknown_are_refused_strict` |
| [ok] | Decision D1 (version policy): `Policy::accept_any_version` reads an encoded v1 and any non-negative version integer (as `Version::Other`), widening nothing else; the strict default refuses both. RFC 5280 §4.1.2.1's advice to accept any version is outline only (unread). Depends on: reader::version_absent_is_v1_and_v2_v3_are_read. | RFC 5280 §4.1.2.1 (outline only); `docs/notes/policy.md` | `reader::version_policy_accepts_unknown_and_encoded_v1` |
| [ok] | Unique identifiers need v2 or v3, extensions need v3 (or an accepted unknown version), and `[1]`, `[2]`, `[3]` must come in that order; each is returned or refused accordingly. Depends on: reader::version_absent_is_v1_and_v2_v3_are_read. | RFC 5280 §A.1 (`TBSCertificate` comments, read) | `reader::fields_after_the_version_follow_the_version` |
| [ok] | The serial number is returned as its minimal INTEGER contents, including zero and negative values as encoded; a non-minimal or non-INTEGER serial is refused. Rules on serial length and sign are profile checks and not made here. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §A.1 (`CertificateSerialNumber`, read); §4.1.2.2 (outline only) | `reader::serial_number_is_returned_as_encoded_including_zero_and_negative` |
| [ok] | Signature algorithm identifiers are typed (object identifier, the complete parameters encoding or none, the whole encoding, a table name); absent and NULL parameters stay different values; the inner and outer identifiers must be the same encoding; a third component is refused. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §A.1 (`AlgorithmIdentifier`, read); §4.1.1.2 (outline only) | `reader::signature_algorithm_identifiers_are_typed_and_must_match` |
| [ok] | Issuer and subject are typed `Name`s: RDNs in encoded order, attributes with an object identifier and the value encoding; an empty issuer, an empty RDN, a SEQUENCE where the SET OF belongs, and an attribute with a missing or extra component are refused; an empty subject is allowed; a `Name` decodes by itself for use inside extensions. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §A.1 (`Name`, `RDNSequence`, `RelativeDistinguishedName`, `AttributeTypeAndValue`, read); §4.1.2.4 (outline only) | `names::rdns_and_attributes_are_typed_and_in_encoded_order`; `names::issuer_must_not_be_empty_subject_may_be`; `names::a_relative_distinguished_name_needs_an_attribute_and_a_set_tag`; `names::names_inside_an_extension_decode_with_the_same_rules` |
| [ok] | Decision D2 (SET OF order): the attributes of a multi-valued RDN must be in DER order (ascending whole encodings, the shorter padded with zero octets) by default, and `Policy::accept_unordered_set_of` accepts any order. The tlskit-der observation that OpenSSL writes input order was not reproduced: OpenSSL 3.5.6 wrote DER order for both fixtures, and the claim that the order was unchecked was wrong (the order is compared on whole encodings, length octet first). Depends on: names::rdns_and_attributes_are_typed_and_in_encoded_order. | X.690 §11.6 (unverified: the ITU index was unreadable; behaviour checked against the OpenSSL fixtures); `docs/notes/policy.md`; `docs/notes/oracles.md` | `names::set_of_order_is_strict_by_default_and_the_policy_flag_accepts_input_order`; `names::openssl_multi_valued_rdns_are_in_der_order_and_read_strict` |
| [ok] | Attribute values are kept as encodings by the reader and read as typed strings on demand (UTF8String, PrintableString, IA5String, NumericString, TeletexString, BMPString, UniversalString, other), each checked against its alphabet; a value that breaks its alphabet is an error from the accessor and never from the reader. Depends on: names::rdns_and_attributes_are_typed_and_in_encoded_order. | RFC 5280 §A.1 (`DirectoryString`, `X520name`, read) | `names::typed_values_check_the_alphabet_of_their_type` |
| [ok] | Validity: UTCTime (50 pivot, Zulu, seconds) and GeneralizedTime (Zulu, seconds, no fraction) are read by berkit's RFC 5280 parsers; a day that does not exist is refused; each time converts to Unix seconds by first-party proleptic-Gregorian arithmetic (checked against Python timegm and over every day of years 1 to 9999). Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §4.1.2.5, §4.1.2.5.1, §4.1.2.5.2 (read) | `time::unix_seconds_match_python_timegm`; `time::utc_time_century_pivot_is_50`; `time::days_that_do_not_exist_are_refused`; `time::text_forms_outside_the_profile_are_refused`; `time::civil_conversion_round_trips_every_day_of_every_year`; `time::civil_fields_and_display_of_an_instant` |
| [ok] | The profile's choice of alternative (UTCTime through 2049, GeneralizedTime from 2050) is a query on the time, not a reader rule, and validity is inclusive at both ends. Depends on: time::unix_seconds_match_python_timegm. | RFC 5280 §4.1.2.5 paragraphs 2 and 3 (read) | `time::the_profile_alternative_is_utc_through_2049_and_generalized_from_2050`; `time::validity_contains_is_inclusive_at_both_ends` |
| [ok] | `SubjectPublicKeyInfo` accessor: the raw DER slice, the typed algorithm identifier, the key BIT STRING with its unused-bit count (padding bits must be zero), and a key kind from the algorithm object identifier (RSA, EC with the named curve when the parameters are an OID, Ed25519, Ed448, X25519, X448, other). The key bits are not decoded. Depends on: reader::signature_algorithm_identifiers_are_typed_and_must_match. | RFC 5280 §A.1 (`SubjectPublicKeyInfo`, read); RFC 3279 §2.3.4 and RFC 5480 §2.1.1 (id-ecPublicKey, read); RFC 8017 appendix C (rsaEncryption, read); RFC 8410 §3 (read) | `reader::spki_accessor_returns_the_raw_encoding_the_algorithm_and_the_key_bits`; `reader::key_kinds_follow_the_algorithm_object_identifier` |
| [ok] | The extension list: each extension with its object identifier, critical flag (absent is FALSE) and value; unknown extensions preserved raw; a malformed extension is `Unparsed` with the others kept; two extensions with the same identifier (even when one is malformed), an empty list, and more than `Policy::max_extensions` are refused. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §4.2 paragraph 2 (read); §A.1 (`Extensions`, `Extension`, read) | `reader::extensions_list_critical_unknown_raw_and_unparsed`; `reader::duplicate_empty_and_excess_extensions_are_refused` |
| [ok] | Decision D3 (encoded default critical): an extension with `critical` encoded as FALSE (the DEFAULT, X.690 §11.5) is `Unparsed` by default and is returned with `critical == false` under `Policy::accept_encoded_default_critical`; a boolean other than 00 or FF is never accepted. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.1 (`Extension`, read); X.690 §11.5 (unverified); `docs/notes/policy.md` | `reader::encoded_default_critical_is_unparsed_strict_and_parsed_by_policy` |
| [ok] | Fixtures: the RFC 5280 C.1 certificate (rebuilt from the annotated dump, 578 octets, offsets checked), six OpenSSL 3.5.6 certificates compared with the captured `openssl x509 -text` output, and the 40 real CA certificates of berkit (copied with provenance) all read strict. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | RFC 5280 §C.1 (read); `docs/notes/oracles.md` | `reader::rfc_5280_c1_certificate_is_read_field_by_field`; `reader::openssl_fixtures_match_the_captured_openssl_text`; `reader::the_forty_real_certificates_read_strict` |
| [ok] | Hostile input: a prefix of every length is refused, every single-bit flip, 40,000 random mutations and nesting bombs (definite and indefinite, to 50,000 levels, in the issuer, the key parameters, an extension value and the outermost position) never panic; everything returned is walked, decoded and rendered under `catch_unwind`, on a 256 KiB stack; a nested extension value past the depth limit is `Unparsed`; 5,000 names and 5,000 extensions stay bounded. Depends on: roadmap_rows::roadmap_rows_match_the_test_suite. | `docs/notes/robustness.md` | `robustness::truncating_at_every_length_never_panics_and_never_reads`; `robustness::flipping_every_bit_never_panics`; `robustness::random_mutations_never_panic`; `robustness::depth_bombs_in_the_certificate_are_refused_on_a_small_stack`; `robustness::a_certificate_with_a_huge_declared_length_does_not_allocate`; `robustness::many_names_and_many_extensions_stay_bounded` |

### M2 Typed extensions

The decoders for the extensions RFC 5280 section 4.2 defines, structure only.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | basicConstraints decodes to `ca` and `pathLenConstraint`; an encoded FALSE `cA` (the DEFAULT), a negative length, extra components and a wrong tag are refused. That pathLenConstraint needs cA and keyCertSign is a profile rule and is not checked. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §4.2.1.9 (read); §A.2 (`BasicConstraints`, read) | `extensions::basic_constraints_default_rule_and_range` |
| [ok] | keyUsage decodes to the nine named bits plus the bit string; it must be a DER named bit list (no trailing zero bit, zero padding) with at least one bit set. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §4.2.1.3 (read); §A.2 (`KeyUsage`, read) | `extensions::key_usage_is_a_named_bit_list_with_a_bit_set` |
| [ok] | extKeyUsage decodes to a non-empty list of key purpose object identifiers. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`ExtKeyUsageSyntax`, `KeyPurposeId`, read); §4.2.1.12 (outline only) | `extensions::extended_key_usage_is_a_non_empty_list_of_object_identifiers` |
| [ok] | GeneralNames (subjectAltName, issuerAltName, and inside other extensions): all nine `GeneralName` alternatives with their implicit or explicit tags (otherName with its explicit value, rfc822Name, dNSName, directoryName as an explicit `Name`, URI, iPAddress of 4 or 16 octets, registeredID; x400Address and ediPartyName kept as encodings), IA5 alphabets checked, the list non-empty, unknown tags refused. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`GeneralName`, `AnotherName`, `EDIPartyName`, read); §4.2.1.6 paragraphs 5 and 12 (read, grep); X.680 §31.2.7 (unverified: the ITU index was unreadable; the explicit directoryName tag was confirmed against OpenSSL output) | `extensions::general_names_check_tags_forms_lengths_and_alphabets` |
| [ok] | subjectKeyIdentifier decodes to the key identifier octets; authorityKeyIdentifier decodes keyIdentifier, authorityCertIssuer and authorityCertSerialNumber in the module's order, and refuses issuer without serial and serial without issuer. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`AuthorityKeyIdentifier`, `KeyIdentifier`, read); §4.2.1.1 (grep only) | `extensions::authority_key_identifier_rules` |
| [ok] | nameConstraints, structure only: permitted and excluded `GeneralSubtrees` with base, minimum (encoded 0 refused) and maximum; at least one list; an iPAddress base is 8 or 32 octets. Matching a name against a subtree is a validator's work. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`NameConstraints`, `GeneralSubtree`, read); §4.2.1.10 paragraphs 3 and 5 (grep) | `extensions::name_constraints_structure` |
| [ok] | certificatePolicies, structure only: non-empty policies, each an object identifier with optional non-empty qualifiers kept as identifier plus encoding. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`CertificatePolicies`, `PolicyInformation`, `PolicyQualifierInfo`, read) | `extensions::certificate_policies_structure` |
| [ok] | cRLDistributionPoints, structure only: `DistributionPoint` with the explicit `DistributionPointName` choice (fullName or nameRelativeToCRLIssuer), reasons as a named bit string and cRLIssuer. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`CRLDistributionPoints`, `DistributionPoint`, `DistributionPointName`, `ReasonFlags`, read) | `extensions::crl_distribution_points_structure` |
| [ok] | authorityInfoAccess, structure only: non-empty `AccessDescription`s of a method object identifier and a `GeneralName`. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (`AuthorityInfoAccessSyntax`, `AccessDescription`, read) | `extensions::authority_info_access_structure` |
| [ok] | `ParsedExtension::decode` dispatches by object identifier; unknown extensions and defined-but-not-yet-decoded ones are `Decoded::Raw`; a malformed value is an error; every extension of the OpenSSL fixture and of RFC 5280 C.1 decodes to the values OpenSSL prints. Depends on: reader::extensions_list_critical_unknown_raw_and_unparsed. | RFC 5280 §A.2 (object identifiers, read); `docs/notes/oracles.md` | `extensions::basic_constraints_key_usage_and_extended_key_usage_from_the_openssl_fixture`; `extensions::subject_alternative_name_has_every_general_name_alternative`; `extensions::key_identifiers_and_authority_key_identifier_from_the_openssl_fixture`; `extensions::name_constraints_policies_crldp_and_aia_structure_from_the_openssl_fixture`; `extensions::unknown_and_not_yet_decoded_extensions_stay_raw`; `extensions::rfc_5280_c1_extensions_decode`; `extensions::decode_dispatch_is_by_object_identifier_and_reports_malformed_values` |

### M3 Display and identifiers

The RFC 4514 renderer and the object identifier table.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | RFC 4514 renderer (display only): RDNs last to first joined by `,`, multi-valued RDNs joined by `+`, the nine short names of RFC 4514 §3, dotted decimal and a `#` hex value for other types, escapes for leading space or `#`, trailing space, the seven special characters, NUL, and all control characters; BMPString and UniversalString converted; TeletexString, non-string and alphabet-breaking values in the `#` form; never panics; at most 256 RDNs (the rest elided with a marker). RFC 5280 §7.1 defines name comparison and does not cite RFC 4514 there (grep); this output is never a comparison key. Depends on: names::rdns_and_attributes_are_typed_and_in_encoded_order. | RFC 4514 §2, §3 paragraphs 15 to 17 (read); RFC 4514 errata (read, editorial only); RFC 5280 §C paragraph 7 (read); RFC 5280 §7.1 (grep only) | `names::rfc_4514_orders_last_to_first_and_joins_multi_valued_rdns_with_plus`; `names::rfc_4514_short_names_are_the_nine_of_section_3`; `names::rfc_4514_escapes_the_characters_of_section_2_4`; `names::rfc_4514_prints_other_string_types_and_unprintable_values_without_failing`; `names::rfc_4514_object_identifier_with_a_huge_arc_does_not_panic`; `names::rfc_4514_elides_beyond_the_table_and_keeps_the_last_names` |
| [ok] | A table of well-known object identifiers as arcs with their specification names (82 entries read from RFC 5280 A.1 and A.2, RFC 4514 §3, RFC 3279, RFC 5480, RFC 5758, RFC 8017 appendix C and RFC 8410 §3), each checked against berkit's encoder and decoder and against the name OpenSSL gives the same arcs (captured once), names and arcs unique, `is` and `name` lookups, dotted-decimal display. Depends on: reader::signature_algorithm_identifiers_are_typed_and_must_match. | RFC 5280 §A.1, §A.2 (read); RFC 5480 §2.1.1 (read); RFC 5758 §3.2 (read); RFC 8017 appendix C (read); RFC 8410 §3 (read); `docs/sources.md` | `oids::every_entry_round_trips_through_berkits_encoder`; `oids::names_and_arcs_are_unique`; `oids::is_requires_the_whole_arc_list`; `oids::every_entry_matches_the_captured_openssl_name`; `oids::arcs_beyond_u64_are_displayed_when_they_fit_128_bits` |

### M4 Remaining extensions

Open: every row is an ignored stub under `tests/ext_more.rs`; the implementer reads the unread anchors through `primarysource` first.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | policyMappings structure: a non-empty sequence of issuerDomainPolicy and subjectDomainPolicy pairs, with the anyPolicy exclusion left to a validator. Depends on: extensions::certificate_policies_structure. | RFC 5280 §A.2 (`PolicyMappings`, read); §4.2.1.5 (outline only) | `ext_more::policy_mappings_structure` |
| [open] | policyConstraints (requireExplicitPolicy and inhibitPolicyMapping as implicit SkipCerts) and inhibitAnyPolicy (SkipCerts), non-negative; the text of the sections is read first for any extra rule. Depends on: extensions::basic_constraints_default_rule_and_range. | RFC 5280 §A.2 (`PolicyConstraints`, `SkipCerts`, `InhibitAnyPolicy`, read); §4.2.1.11, §4.2.1.14 (outline only) | `ext_more::policy_constraints_and_inhibit_any_policy` |
| [open] | subjectInfoAccess and freshestCRL decode with the types of authorityInfoAccess and cRLDistributionPoints (same ASN.1 types, own object identifiers). Depends on: extensions::authority_info_access_structure, extensions::crl_distribution_points_structure. | RFC 5280 §A.2 (`SubjectInfoAccessSyntax`, `FreshestCRL`, read) | `ext_more::subject_info_access_and_freshest_crl_dispatch` |
| [open] | privateKeyUsagePeriod (GeneralizedTime notBefore and notAfter, one present) and subjectDirectoryAttributes (non-empty attributes with value sets). Depends on: extensions::decode_dispatch_is_by_object_identifier_and_reports_malformed_values. | RFC 5280 §A.2 (read); §4.2.1.8 (outline only) | `ext_more::private_key_usage_period_and_subject_directory_attributes` |
| [open] | The two policy qualifiers decode: CPSuri as IA5String and UserNotice with noticeRef and explicitText (DisplayText of IA5, Visible, BMP or UTF8, size 1 to 200); RFC 6818's change to the explicitText encodings is read first. Depends on: extensions::certificate_policies_structure. | RFC 5280 §A.2 (`CPSuri`, `UserNotice`, `DisplayText`, read); RFC 6818 §3 (outline only; status read) | `ext_more::policy_qualifiers_cps_and_user_notice` |
| [open] | Internationalized forms of GeneralName: SmtpUTF8Mailbox as an otherName (RFC 9598) and the DNS and email forms of RFC 9549; the object identifier and ASN.1 are read from the RFC text first, never typed from memory. Depends on: extensions::general_names_check_tags_forms_lengths_and_alphabets. | RFC 9598 (status only); RFC 9549 (status only) | `ext_more::internationalized_names_rfc_9549_and_9598` |
| [open] | noRevAvail (RFC 9608) decodes as an extension with its own identifier and id-alg-unsigned (RFC 9925) is a table entry; both identifiers are read from the RFCs first. Depends on: extensions::decode_dispatch_is_by_object_identifier_and_reports_malformed_values. | RFC 9608 (status only); RFC 9925 (status only) | `ext_more::no_rev_avail_and_unsigned_algorithm` |

### M5 Algorithms and key encodings

Open: every row is an ignored stub under `tests/algorithms.rs`; the implementer reads the unread anchors through `primarysource` first.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | RSAPublicKey (modulus and public exponent, minimal positive INTEGERs) inside the subjectPublicKey bits of an rsaEncryption key, with the NULL parameter rule. Depends on: reader::key_kinds_follow_the_algorithm_object_identifier. | RFC 8017 §A.1.1 (unread); RFC 3279 §2.3.1 (outline only) | `algorithms::rsa_public_key_decoder` |
| [open] | ECParameters of id-ecPublicKey (RFC 5480 §2.1.1.1 paragraphs 1 and 2 are read first) and the ECPoint octets in the key bits, with the curves of RFC 5480 beyond the three in the table. Depends on: reader::key_kinds_follow_the_algorithm_object_identifier. | RFC 5480 §2.1.1.1, §2.2 (unread beyond the curve identifiers) | `algorithms::ec_parameters_and_point` |
| [open] | Ed25519, Ed448, X25519 and X448 keys: parameters absent and the key length of the curve, from RFC 8410. Depends on: reader::key_kinds_follow_the_algorithm_object_identifier. | RFC 8410 §3 (identifiers read; the parameter and length rules are unread) | `algorithms::edwards_and_montgomery_key_rules` |
| [open] | RSASSA-PSS parameters (hash, mask generation, salt length, trailer) as a typed structure, and the parameters-absent or NULL rule per signature algorithm of RFC 5758 and RFC 8017. Depends on: reader::signature_algorithm_identifiers_are_typed_and_must_match. | RFC 8017 §A.2.3 (unread); RFC 5758 §3.2 (read: parameters omitted for ecdsa-with-SHA2) | `algorithms::rsassa_pss_and_signature_parameter_rules` |
| [open] | DSA keys and parameters and the legacy hash identifiers (md2, md5, sha1 with RSA) as typed values, display only. Depends on: oids::every_entry_round_trips_through_berkits_encoder. | RFC 3279 §2.2, §2.3.2 (unread) | `algorithms::dsa_and_legacy_algorithms` |

### M6 CRL reader

Open: every row is an ignored stub under `tests/crl.rs`; the implementer reads the unread anchors through `primarysource` first.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | A `CertificateList` reader mirroring the certificate reader: version v2 only when present, signature algorithm equality, issuer, thisUpdate and optional nextUpdate, revokedCertificates entries (serial, revocationDate, entry extensions), crlExtensions, with the same strict default and policy. Depends on: reader::rfc_5280_c1_certificate_is_read_field_by_field. | RFC 5280 §A.1 (`CertificateList`, `TBSCertList`, read); §5 (outline only) | `crl::tbs_cert_list_reader` |
| [open] | CRL extensions: cRLNumber, deltaCRLIndicator, issuingDistributionPoint (the at-most-one-TRUE rule), and authorityKeyIdentifier and freshestCRL reuse. Depends on: extensions::authority_key_identifier_rules. | RFC 5280 §A.2 (read); §5.2 (outline only) | `crl::crl_extensions` |
| [open] | CRL entry extensions: reasonCode (the ENUMERATED values of A.2, with 7 unassigned), invalidityDate, certificateIssuer, holdInstructionCode. Depends on: time::unix_seconds_match_python_timegm. | RFC 5280 §A.2 (`CRLReason`, `InvalidityDate`, read); §5.3 (outline only) | `crl::crl_entry_extensions` |
| [open] | The RFC 5280 C.4 CRL (rebuilt from the dump, as C.1 was) and OpenSSL-generated CRLs compared with `openssl crl -text`. Depends on: reader::rfc_5280_c1_certificate_is_read_field_by_field. | RFC 5280 §C.4 (outline only) | `crl::crl_fixtures_and_oracles` |

### M7 Names, display and profile checks

Open: every row is an ignored stub under `tests/names_more.rs`; the implementer reads the unread anchors through `primarysource` first.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Dotted-decimal rendering of an arc that does not fit 128 bits, as a numeric object identifier rather than the placeholder. Depends on: names::rfc_4514_object_identifier_with_a_huge_arc_does_not_panic. | RFC 4514 §3 (`numericoid`, unread beyond the table) | `names_more::rfc_4514_arcs_above_128_bits` |
| [open] | A decision (owner): whether TeletexString and other legacy strings get a character mapping in the renderer or stay in the hex form. Depends on: names::rfc_4514_prints_other_string_types_and_unprintable_values_without_failing. | RFC 4514 §2.4 (read) | `names_more::teletex_and_legacy_string_mapping` |
| [open] | An optional profile lint, separate from the reader: criticality of basicConstraints and keyUsage, keyCertSign needs cA, pathLen needs both, serial size, signature algorithm parameters, an empty subject needs a critical subjectAltName, each a named finding and never a read error. Depends on: extensions::basic_constraints_default_rule_and_range, extensions::key_usage_is_a_named_bit_list_with_a_bit_set. | RFC 5280 §4.1.2, §4.2.1 (partly read: §4.2.1.3, §4.2.1.9) | `names_more::profile_lint` |

### M8 Oracles and release

Open: every row is an ignored stub under `tests/oracles_more.rs`; the implementer reads the unread anchors through `primarysource` first.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | More one-time OpenSSL oracle fixtures: a v2 certificate with unique identifiers, DSA, RSA-PSS, an email SAN with non-ASCII, a name with BMPString and TeletexString, each with the captured text and a labelled provenance. Depends on: reader::openssl_fixtures_match_the_captured_openssl_text. | `docs/notes/oracles.md` | `oracles_more::more_openssl_fixtures` |
| [open] | A differential test against a second independent first-party reader (tlskit-der's own parsing, or the Python pkix project's) on the fixtures and the real certificates, outside this crate's dependencies. Depends on: reader::the_forty_real_certificates_read_strict. | `docs/notes/oracles.md` | `oracles_more::second_reader_differential` |
| [open] | The CI jobs for MSRV 1.85 and the two no_std targets have run green on a pushed branch (not done: nothing was pushed). Depends on: nostd::ci_checks_the_berkit_sibling_out_beside_the_repository. | `.github/workflows/ci.yml` | `oracles_more::msrv_and_no_std_runs_in_ci` |
| [open] | The crate name is confirmed free (`python names.py --crates x509kit`) before `publish = false` is removed; an owner decision. Depends on: nostd::manifest_has_no_third_party_dependency. | `Cargo.toml` | `oracles_more::crate_name_and_publication` |
