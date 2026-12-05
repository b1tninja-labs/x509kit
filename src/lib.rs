//! A first-party X.509 certificate reader with typed extensions (RFC 5280 structures), built on berkit's DER
//! parser. No I/O, no allocation, no third-party dependency.
//!
//! [`read`] calls berkit for identifier and length octets (X.690 10.1), walks the `Certificate` of RFC 5280
//! 4.1 by tag, and returns slices the input already holds. It reads and displays; it does not check a
//! signature, decide trust, compare names or read PEM. A [`Policy`] decides the three places where real encoders
//! disagree with DER; the default is strict.
//!
//! The typed decoders ([`ParsedExtension::decode`], [`extvals`]) return structure only. The [`display`] module
//! renders names and values as text for people: its output is **display only** and is never a comparison key.
//!
//! ```
//! assert!(x509kit::read(&[]).is_err());
//! ```

#![no_std]

pub mod algorithms_more;
mod cert;
pub mod crl;
mod der;
pub mod display;
mod error;
mod ext;
pub mod extvals;
pub mod extvals_more;
mod general_name;
mod keys;
mod name;
pub mod oids;
mod policy;
pub mod profile;
mod spki;
mod time;

pub use algorithms_more::{
    DsaParameters, DsaPublicKey, HashAlgorithm, KeyType, MaskGen, MlDsaLevel, Padding, PssParams,
    PssViolation, RawKey, RawKeyKind, RsaPssPublicKey, SignatureAlgorithm, SignatureScheme,
};
pub use berkit::bitstring::BitString;
pub use berkit::oid::{Arc, ObjectIdentifier};
pub use cert::{Certificate, TbsCertificate, Version, read, read_with};
pub use error::{Error, Structure, StructureKind};
pub use ext::{Decoded, Extension, ExtensionIter, Extensions, ParsedExtension};
pub use general_name::{GeneralName, GeneralNameIter, GeneralNames};
pub use keys::{Curve, EcPublicKey, PointForm, RsaPublicKey};
pub use name::{Attribute, AttributeValue, Attributes, Name, Rdn, Rdns};
pub use policy::Policy;
pub use spki::{AlgorithmIdentifier, KeyKind, SubjectPublicKeyInfo};
pub use time::{Civil, Time, TimeKind, Validity, civil_from_days, days_from_civil};
