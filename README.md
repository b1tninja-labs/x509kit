# x509kit

A first-party Rust X.509 certificate and CRL reader with typed extensions (RFC 5280 structures), no I/O and no third-party dependency, built on berkit; reads and displays, never decides trust.

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add x509kit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
