//! Text for people: **display only**.
//!
//! Nothing here is a comparison key, an identifier, or input to a security decision. Two different names can
//! print the same, and one name can print in more than one way (RFC 4514 2.2 allows the attributes of a
//! multi-valued RDN in any order; RFC 5280 7.1 defines the comparison, and it is not a string comparison).
//! Every function writes to a [`core::fmt::Write`] through [`core::fmt::Display`], allocates nothing, and does
//! not panic on any input.

use core::fmt::{self, Display, Formatter, Write};

use berkit::oid::ObjectIdentifier;

use crate::name::{Attribute, AttributeValue, Name, Rdn};
use crate::oids;
use crate::time::Time;

/// The most relative distinguished names [`Rfc4514`] prints. A name with more prints its last ones (RFC 4514 2.1
/// starts with the last) and then `,<n more elided>`: the renderer keeps a fixed-size table of positions so
/// that a hostile name cannot make it quadratic or allocate.
pub const MAX_RDNS: usize = 256;

/// An object identifier in dotted decimal. An arc that does not fit 128 bits prints as `<arc:HEX>` with the
/// subidentifier octets in hex (display only: that is not a numeric object identifier).
#[derive(Clone, Copy, Debug)]
pub struct Oid<'a>(pub ObjectIdentifier<'a>);

impl Display for Oid<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.0.arcs().enumerate() {
            if i > 0 {
                f.write_char('.')?;
            }
            if let Some(v) = arc.to_u128() {
                write!(f, "{v}")?;
            } else {
                f.write_str("<arc:")?;
                for b in arc.octets() {
                    write!(f, "{b:02X}")?;
                }
                f.write_char('>')?;
            }
        }
        Ok(())
    }
}

/// Octets as upper-case hexadecimal, no separator.
#[derive(Clone, Copy, Debug)]
pub struct Hex<'a>(pub &'a [u8]);

impl Display for Hex<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// A [`Time`] as `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Clone, Copy, Debug)]
pub struct Iso<'a>(pub Time<'a>);

impl Display for Iso<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let c = self.0.civil();
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        )
    }
}

/// A [`Name`] as an RFC 4514 string (section 2): the relative distinguished names last to first, separated by
/// `,`; the attributes of a multi-valued one by `+` in the order encoded; the short names of RFC 4514 3 for
/// `CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC` and `UID`, dotted decimal otherwise; a value of an unlisted
/// type, or one with no UTF-8 string form here, as `#` and the hexadecimal of its encoding (2.4).
///
/// Values are escaped as 2.4 says: a leading space or `#`, a trailing space, and `"` `+` `,` `;` `<` `>` `\`
/// get a backslash, and so do the control characters U+0000 to U+001F, U+007F and U+0080 to U+009F (as a backslash and
/// two hex digits per UTF-8 octet), which the RFC allows ("other characters may be escaped") and a terminal needs
/// (see [`escape_rfc4514`]). A string value that
/// is not valid for its type prints in the `#` form instead of failing. `TeletexString` has no mapping here and
/// prints in the `#` form.
///
/// **Display only.** See the module documentation.
#[derive(Clone, Copy, Debug)]
pub struct Rfc4514<'a>(pub Name<'a>);

impl Display for Rfc4514<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let total = self.0.rdns().count();
        let skip = total.saturating_sub(MAX_RDNS);
        let mut table: [Option<Rdn<'_>>; MAX_RDNS] = [None; MAX_RDNS];
        let mut kept = 0usize;
        for (slot, rdn) in table.iter_mut().zip(self.0.rdns().skip(skip)) {
            *slot = Some(rdn);
            kept += 1;
        }
        let mut first = true;
        for rdn in table[..kept].iter().rev().flatten() {
            if !first {
                f.write_char(',')?;
            }
            first = false;
            write_rdn(f, *rdn)?;
        }
        if skip > 0 {
            write!(f, ",<{skip} more elided>")?;
        }
        Ok(())
    }
}

fn write_rdn(f: &mut Formatter<'_>, rdn: Rdn<'_>) -> fmt::Result {
    for (i, attr) in rdn.attributes().enumerate() {
        if i > 0 {
            f.write_char('+')?;
        }
        write_attribute(f, &attr)?;
    }
    Ok(())
}

/// RFC 4514 3, the table of names an implementation MUST recognize.
fn short_name(oid: &ObjectIdentifier<'_>) -> Option<&'static str> {
    const SHORT: &[(&[u64], &str)] = &[
        (oids::AT_COMMON_NAME, "CN"),
        (oids::AT_LOCALITY_NAME, "L"),
        (oids::AT_STATE_OR_PROVINCE_NAME, "ST"),
        (oids::AT_ORGANIZATION_NAME, "O"),
        (oids::AT_ORGANIZATIONAL_UNIT_NAME, "OU"),
        (oids::AT_COUNTRY_NAME, "C"),
        (oids::AT_STREET_ADDRESS, "STREET"),
        (oids::DOMAIN_COMPONENT, "DC"),
        (oids::USER_ID, "UID"),
    ];
    SHORT
        .iter()
        .find(|(arcs, _)| oids::is(oid, arcs))
        .map(|(_, n)| *n)
}

fn write_attribute(f: &mut Formatter<'_>, attr: &Attribute<'_>) -> fmt::Result {
    let short = short_name(&attr.oid);
    match short {
        Some(n) => f.write_str(n)?,
        None => write!(f, "{}", Oid(attr.oid))?,
    }
    f.write_char('=')?;
    if short.is_none() {
        return write_hash(f, attr.value);
    }
    match attr.typed_value() {
        Ok(
            AttributeValue::Utf8(s)
            | AttributeValue::Printable(s)
            | AttributeValue::Ia5(s)
            | AttributeValue::Numeric(s),
        ) => write_escaped(f, s.chars()),
        Ok(AttributeValue::Bmp(b)) => write_decoded(f, attr, b, 2),
        Ok(AttributeValue::Universal(b)) => write_decoded(f, attr, b, 4),
        _ => write_hash(f, attr.value),
    }
}

/// `#` and the hexadecimal of the encoding. RFC 4514 2.4 paragraph 1.
fn write_hash(f: &mut Formatter<'_>, encoding: &[u8]) -> fmt::Result {
    f.write_char('#')?;
    write!(f, "{}", Hex(encoding))
}

/// A `BMPString` (UTF-16BE, no surrogates allowed) or `UniversalString` (UCS-4BE): converted to characters, or
/// printed in the `#` form when a unit is not a scalar value.
fn write_decoded(
    f: &mut Formatter<'_>,
    attr: &Attribute<'_>,
    data: &[u8],
    width: usize,
) -> fmt::Result {
    let decode = |chunk: &[u8]| {
        let mut v = 0u32;
        for &b in chunk {
            v = (v << 8) | u32::from(b);
        }
        char::from_u32(v)
    };
    if data
        .chunks(width)
        .any(|c| c.len() != width || decode(c).is_none())
    {
        return write_hash(f, attr.value);
    }
    write_escaped(f, data.chunks(width).filter_map(decode))
}

fn write_escaped(f: &mut Formatter<'_>, chars: impl Iterator<Item = char> + Clone) -> fmt::Result {
    escape_chars(f, chars)
}

/// Write `value` as an RFC 4514 2.4 `AttributeValue` string: the escapes [`Rfc4514`] applies, for a string that
/// is already text.
///
/// A space or `#` at the start, a space at the end, and each of `"` `+` `,` `;` `<` `>` `\` get a backslash;
/// every control character gets a backslash and two upper-case hexadecimal digits per UTF-8 octet: U+0000 to
/// U+001F and U+007F as one escape (`\00`), the C1 controls U+0080 to U+009F as two (`\C2\85`). RFC 4514 2.4
/// requires only the null; "other characters may be escaped", and the controls are escaped here because U+009B
/// is the 8-bit control sequence introducer of a terminal. Nothing else changes, and `=` is not escaped.
///
/// **Display only.** An empty string writes nothing.
///
/// # Errors
///
/// Whatever `out` returns.
pub fn escape_rfc4514(value: &str, out: &mut impl Write) -> fmt::Result {
    escape_chars(out, value.chars())
}

/// [`escape_rfc4514`] as a [`Display`] value.
#[derive(Clone, Copy, Debug)]
pub struct Escaped<'a>(pub &'a str);

impl Display for Escaped<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        escape_rfc4514(self.0, f)
    }
}

fn escape_chars(out: &mut impl Write, chars: impl Iterator<Item = char> + Clone) -> fmt::Result {
    let count = chars.clone().count();
    for (i, c) in chars.enumerate() {
        let (first, last) = (i == 0, i + 1 == count);
        match c {
            ' ' if first || last => out.write_str("\\ ")?,
            '#' if first => out.write_str("\\#")?,
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.write_char('\\')?;
                out.write_char(c)?;
            }
            '\u{0}'..='\u{1f}' | '\u{7f}' | '\u{80}'..='\u{9f}' => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    write!(out, "\\{b:02X}")?;
                }
            }
            _ => out.write_char(c)?,
        }
    }
    Ok(())
}
