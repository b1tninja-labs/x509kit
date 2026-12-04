//! A first-party Rust X.509 certificate and CRL reader with typed extensions (RFC 5280 structures), no I/O and no third-party dependency, built on berkit; reads and displays, never decides trust.

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "x509kit");
    }
}
