# Mutation checks

Each mutant was applied alone to the committed source (own `CARGO_TARGET_DIR` under `D:/temp`, 120 s cap per run), the test
binary named in the table was run, and the file was restored (`git checkout` / rewrite). "Killed" means a test failed; the
failing test is named. Run on 2026-12-04.

| Mutant | Killed by |
|---|---|
| days-from-civil era length 146,097 -> 146,096 | `time::utc_time_century_pivot_is_50`, `the_profile_alternative...` |
| calendar-day check disabled | `time::days_that_do_not_exist_are_refused` |
| validity `contains` lower bound exclusive | `time::validity_contains_is_inclusive_at_both_ends` |
| GeneralizedTime boundary `>=` 2050 -> `>` | `time::the_profile_alternative...` |
| `setof_greater` comparison inverted | `names::set_of_order...`, `openssl_multi_valued_rdns...` |
| `accept_unordered_set_of` ignored | `names::set_of_order_is_strict_by_default...` |
| empty issuer allowed | `names::issuer_must_not_be_empty_subject_may_be` |
| encoded v1 accepted without the flag; unknown version without the flag | `reader::version_encoded_default_and_unknown_are_refused_strict` (and `version_policy...`) |
| unique identifiers allowed in v1; extensions allowed in v2 | `reader::fields_after_the_version_follow_the_version` (each) |
| inner/outer signature algorithm equality skipped | `reader::signature_algorithm_identifiers_are_typed_and_must_match` |
| duplicate extension check disabled; extension cap raised | `reader::duplicate_empty_and_excess_extensions_are_refused` (each) |
| encoded-default `critical` accepted without the flag; BOOLEAN tag form changed | `reader::encoded_default_critical...` (and the fixtures test) |
| extension value checked under unlimited depth instead of the policy | `robustness::depth_bombs...` |
| keyUsage with no bit accepted; AKI pairing skipped; encoded minimum 0 accepted; encoded cA FALSE accepted; empty name constraints accepted | the matching `extensions::` test (each) |
| iPAddress lengths widened (name and constraint) | `extensions::general_names...`, `name_constraints_structure` |
| directoryName tag `[4]` primitive instead of constructed; empty GeneralNames accepted | `extensions::general_names...` |
| RFC 4514: leading `#` unescaped; trailing space unescaped; DEL unescaped; RDN order not reversed; `+` as `,`; OU as O | `names::rfc_4514_...` (each) |
| table arc `id-ce-keyUsage` 15 -> 16; secp384r1 34 -> 35; ecdsa-with-SHA512 4 -> 3 | `oids::...`, `reader::openssl_fixtures...`, `oids::every_entry_matches_the_captured_openssl_name` |
| EC curve accepted from a non-OID tag | `reader::key_kinds...` (**survived first**: the test used `NULL`, whose empty contents fail to decode anyway; a test with an OCTET STRING holding valid arcs was added and kills it) |
| `parameters` extra component check skipped | `reader::signature_algorithm_identifiers...` |
| matrix: forward dependency; renamed test; ignore removed; SHA-1 constant; unknown status | `roadmap_rows::...` (each) |
| CI berkit `path:` removed; `#![no_std]` removed; registry dependency added; clippy msrv 1.84; `alloc` use in `src` | `nostd::...` (each) |
| RFC misspelt in sources; note renamed in layout | `docs_sync::...` |
| renderer table index out of range at 256; extension cap removed; render skip(0) | `robustness::many_names...`, `names::rfc_4514_elides...` |

Survivors: `Utc` boundary `<` 2050 -> `<=` (equivalent: UTCTime cannot name 2050-01-01T00:00:00Z); an out-of-bounds index in the
`setof_greater` padding branch (unreachable for well-formed elements, since different lengths differ at the length octet
before any padding matters); one mutant that changed nothing. The sweeps in `tests/robustness.rs` fail on a panic in the
renderer (shown above) but did not find an unreachable branch.

Not mutated: berkit (not this repository), and `derived_id` pins beyond the SHA-1 constant.
