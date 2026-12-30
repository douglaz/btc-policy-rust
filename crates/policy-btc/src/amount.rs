//! Amounts as Bitcoin Core writes them: decimal numbers of whole coins (`OPR-32`).

use serde_json::Value;

/// The satoshis of an amount. A number with a part of a satoshi is no amount. The parser has kept every
/// amount of eight decimal places that can exist.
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
            ("1e-9", None),
            ("-0.00000001", None),
            ("-1", None),
            ("\"1\"", None),
        ] {
            assert_eq!(sats(&serde_json::from_str(text).unwrap()), amount, "{text}");
        }
    }
}
