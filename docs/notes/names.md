# Names

`Name`, `Rdn` and `Attribute` borrow from the input. A name is only built after every RDN and attribute was walked, so its
iterators never meet a damaged element (the tlskit-der request for an error item is answered by construction; the fuzz
sweeps confirm no iterator ends early on a read certificate). Attribute values stay encodings; `typed_value()` is the strict
view (alphabet checks), because real certificates carry PrintableStrings with `*` and `_` and a reader must not refuse them.

**SET OF order (D2).** Strict by default (`policy.md`, `oracles.md`).

**RFC 4514 (`display::Rfc4514`).** RFC 4514 is the LDAP string form (§2 read). RFC 5280 does not cite it in §7.1 (grep) and
only cites it informatively and in Appendix C paragraph 7 for its examples; RFC 5280 §7.1 defines the comparison, which is not
string comparison. So the output is display only: two names can print the same, and one name can print several ways (the
attributes of a multi-valued RDN may be in any order, RFC 4514 §2.2). Choices: attribute order is the encoded order; the nine
short names are the ones §3 lists; values of unlisted types and values with no UTF-8 string form here (TeletexString, other
types, strings that break their alphabet or UTF-8) use the `#` hex form of §2.4 paragraph 1; control characters U+0000 to
U+001F and U+007F are escaped as `\XX` although §2.4 requires only NUL; an object identifier arc beyond 128 bits prints as
`<arc:HEX>` (not a valid numericoid; a row is open); at most 256 RDNs are printed. The RFC 5280 C.1 issuer prints as
`CN=Example CA,DC=example,DC=com`: RFC 5280 writes the descriptors in lower case, which RFC 4514 treats as the same.
