//! Amounts as Bitcoin Core writes them: decimal numbers of whole coins (`OPR-32`).

use serde_json::Value;
use std::borrow::Cow;

/// The satoshis of an amount. A number with a part of a satoshi is no amount.
pub fn sats(number: &Value) -> Option<u64> {
    let (negative, digits, exponent) = decimal(&number.as_number()?.to_string())?;
    if digits.is_empty() {
        return Some(0);
    }
    let scale = 10u64.checked_pow(exponent.checked_add(8)?.try_into().ok()?)?;
    let whole = digits.parse::<u64>().ok().filter(|_| !negative)?;
    whole.checked_mul(scale)
}

/// The sign, the digits without the zeros around them, and the power of ten of the last digit.
fn decimal(number: &str) -> Option<(bool, String, i64)> {
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let positive = mantissa.trim_start_matches('-');
    let (whole, fraction) = positive.split_once('.').unwrap_or((positive, ""));
    let digits = [whole, fraction].concat();
    let digits = digits.trim_start_matches('0');
    let short = digits.trim_end_matches('0');
    if short.is_empty() {
        return Some((false, String::new(), 0));
    }
    let zeros = i64::try_from(digits.len() - short.len()).ok()?;
    let exponent = exponent.parse::<i64>().ok()?.checked_add(zeros)?;
    let exponent = exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?;
    Some((positive != mantissa, short.into(), exponent))
}

/// Read one JSON value. A number that a binary fraction would change is read as `null`, so that `sats`
/// never sees another amount than the text has. Bitcoin Core's own amounts are all kept.
pub(crate) fn read(text: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice(&exact(text))
}

fn exact(text: &[u8]) -> Cow<'_, [u8]> {
    let mut kept = Cow::Borrowed(text);
    let (mut at, mut quoted, mut shift) = (0, false, 0);
    while at < text.len() {
        let numeric = |byte: &u8| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E');
        match text[at] {
            b'\\' if quoted => at += 1,
            b'"' => quoted = !quoted,
            b'-' | b'0'..=b'9' if !quoted => {
                let end = text[at..].iter().position(|byte| !numeric(byte));
                let end = end.map_or(text.len(), |size| at + size);
                if changed(&text[at..end]) {
                    kept.to_mut().splice(at - shift..end - shift, *b"null");
                    shift += end - at - 4;
                }
                at = end;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    kept
}

/// Whether this is a number whose nearest binary fraction is written in another way.
fn changed(token: &[u8]) -> bool {
    let fraction = token.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E'));
    let read = || {
        let near = serde_json::from_slice::<f64>(token).ok()?;
        Some(decimal(&near.to_string()) != decimal(std::str::from_utf8(token).ok()?))
    };
    fraction && read().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_amount_is_read_exactly_or_not_at_all() {
        for (text, amount) in [
            ("0", Some(0)),
            ("0.00000000", Some(0)),
            ("0.00000001", Some(1)),
            ("1e-8", Some(1)),
            ("0.0000000100", Some(1)),
            ("20999999.97690000", Some(2_099_999_997_690_000)),
            ("20999999.97689999", Some(2_099_999_997_689_999)),
            ("2.5E+1", Some(2_500_000_000)),
            ("184467440737", Some(18_446_744_073_700_000_000)),
            ("184467440738", None),
            ("0.000000005", None),
            ("0.000000015", None),
            // Binary fractions make another amount of these.
            ("20999999.976900001", None),
            ("0.1000000000000000000001", None),
            ("1e-400", None),
            ("1e-9", None),
            ("-0.00000001", None),
            ("-1", None),
            ("\"1\"", None),
        ] {
            let reply = format!(r#"{{"\"0.1000000000000000000001":[{text},"0.1000000000000000000001"],"n":7}}"#);
            let reply = read(reply.as_bytes()).unwrap();
            let row = &reply["\"0.1000000000000000000001"];
            assert_eq!(sats(&row[0]), amount, "{text}");
            assert_eq!((&row[1], &reply["n"]), (&"0.1000000000000000000001".into(), &7.into()));
        }
        // What is no JSON stays none.
        for text in ["1.0.0", "-", "1e", "01.5", "[0.1000000000000000000001", "\"\\"] {
            assert!(read(text.as_bytes()).is_err(), "{text}");
        }
    }
}
