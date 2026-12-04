# x509kit

A first-party Rust X.509 certificate and CRL reader with typed extensions (RFC 5280 structures), no I/O and no third-party dependency, built on berkit; reads and displays, never decides trust.

Status: the certificate reader, typed extension decoders (structure only), RFC 4514 display helpers (with a public
escaper), a stand-alone `SubjectPublicKeyInfo` reader with typed RSA and EC key accessors, and an object identifier table
are built; CRLs, the other key encodings and the remaining extensions are open rows in `ROADMAP.md`.
Needs a sibling checkout of `berkit` at `../berkit` (see `AGENTS.md`).

## Use

    let cert = x509kit::read(der)?;                      // strict DER; `read_with(der, &Policy::LENIENT)` for leniency
    let not_after = cert.tbs.validity.not_after.unix;   // seconds since 1970
    let subject = x509kit::display::Rfc4514(cert.tbs.subject).to_string(); // display only, never a comparison key
    let spki = x509kit::SubjectPublicKeyInfo::decode(public_key_der)?;  // a `PUBLIC KEY` block, outside a certificate
    let rsa = spki.rsa_public_key()?;                                    // modulus and exponent; or `spki.ec_public_key()?`

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
    cargo build
    cargo +1.85 build

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
