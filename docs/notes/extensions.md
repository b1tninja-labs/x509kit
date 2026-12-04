# Extension decoders

Each decoder takes the DER contents of `extnValue` and checks the structure of RFC 5280 Appendix A.2 (read): tags (implicit
tagging for the module, an explicit tag where the tagged type is a CHOICE: `directoryName` and the `DistributionPointName`
wrapper), DEFAULT components absent when equal to the default, non-empty `SIZE (1..MAX)` lists, non-negative
`INTEGER (0..MAX)`, string alphabets, field order. Offsets in errors count from the start of the value.

They do not decide: which extensions a certificate must carry, whether one may be critical, that `pathLenConstraint` needs
`cA` and `keyCertSign`, that a name satisfies a constraint, whether a SAN is empty-string. Those are a validator's or a lint's
(rows in M7). Open decoders: policyMappings, policyConstraints, inhibitAnyPolicy, subjectInfoAccess, freshestCRL,
privateKeyUsagePeriod, subjectDirectoryAttributes, qualifier contents (M4); they return `Decoded::Raw`, with the value intact.

The iterators (`Items`, `GeneralNameIter`) re-parse validated bytes with the most permissive policy; they cannot fail on bytes
the decode accepted.
