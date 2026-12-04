use std::collections::{BTreeMap, BTreeSet};

use caseless::Caseless;
use num_bigint::BigInt;
use qid_core::models::ScimCustomAttributes;
use serde_json::{Number, Value};
use unicode_normalization::UnicodeNormalization;

/// How a primitive SCIM literal is compared to a stored value. The caller
/// validates schema-specific string formats (dateTime, binary and reference).
#[derive(Clone, Copy, Debug)]
pub enum ScimCustomFilterKind {
    ExactString,
    CaselessString,
    Boolean,
    Integer,
    Decimal,
}

impl ScimCustomFilterKind {
    const ALL: [Self; 5] = [
        Self::ExactString,
        Self::CaselessString,
        Self::Boolean,
        Self::Integer,
        Self::Decimal,
    ];

    fn key(self, value: &Value) -> Option<String> {
        // Encode string contents as JSON strings inside the token to escape NUL
        // without aliasing a literal escape. Both SQL engines can compare the
        // resulting text without interpreting the original JSON scalar.
        Some(match self {
            Self::ExactString => format!("s{}", serde_json::json!(value.as_str()?)),
            Self::CaselessString => {
                let folded: String = value
                    .as_str()?
                    .chars()
                    .nfd()
                    .default_case_fold()
                    .nfd()
                    .collect();
                format!("c{}", serde_json::json!(folded))
            }
            Self::Boolean => format!("b{}", value.as_bool()?),
            Self::Integer => {
                let number = value.as_number()?;
                if let Some(integer) = number.as_i64() {
                    format!("i{integer}")
                } else if let Some(integer) = number.as_u64() {
                    format!("i{integer}")
                } else {
                    return None;
                }
            }
            Self::Decimal => decimal_key(value.as_number()?)?,
        })
    }
}

/// A typed, pre-normalized filter literal, shared by File and SQL storage.
#[derive(Debug)]
pub struct ScimCustomFilterValue {
    kind: ScimCustomFilterKind,
    key: String,
}

impl ScimCustomFilterValue {
    pub fn new(kind: ScimCustomFilterKind, value: &Value) -> Option<Self> {
        Some(Self {
            kind,
            key: kind.key(value)?,
        })
    }

    fn matches(&self, candidate: &Value) -> bool {
        self.kind.key(candidate).as_deref() == Some(&self.key)
    }
}

/// Predicate for a readable, flat primitive custom attribute.
#[derive(Debug)]
pub enum ScimCustomFilter {
    Eq(ScimCustomFilterValue),
    Present,
}

impl ScimCustomFilter {
    pub(crate) fn matches(&self, stored: &Value, multi_valued: bool) -> bool {
        let matches = |value: &Value| match self {
            Self::Eq(expected) => expected.matches(value),
            Self::Present => match value {
                Value::String(text) => !text.is_empty(),
                Value::Bool(_) | Value::Number(_) => true,
                _ => false,
            },
        };
        if multi_valued {
            stored
                .as_array()
                .is_some_and(|items| items.iter().any(matches))
        } else {
            matches(stored)
        }
    }

    pub(crate) fn sql_key(&self, multi_valued: bool) -> Option<String> {
        match self {
            Self::Eq(value) => Some(with_shape(value.key.clone(), multi_valued)),
            Self::Present => None,
        }
    }
}

fn with_shape(mut key: String, multi_valued: bool) -> String {
    if multi_valued {
        key.insert(0, 'a');
    }
    key
}

/// A coefficient and base-10 exponent, stripped of redundant zeros. No
/// binary float conversion, and even huge exponents are kept unexpanded.
fn decimal_key(number: &Number) -> Option<String> {
    let raw = number.as_str();
    let (mantissa, exponent) = raw.split_once(['e', 'E']).unwrap_or((raw, "0"));
    let (sign, mantissa) = mantissa
        .strip_prefix('-')
        .map_or(("", mantissa), |m| ("-", m));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some("d0".into());
    }
    let coefficient = digits.trim_end_matches('0');
    let exponent =
        exponent.parse::<BigInt>().ok()? + (digits.len() - coefficient.len()) - fraction.len();
    Some(format!("d{sign}{coefficient}e{exponent}"))
}

/// Projection depends only on stored JSON, not realm configuration. Reconfiguring
/// caseExact needs no rewrite. A row owns its projection and replaces it on write.
pub(crate) fn filter_keys(attributes: &ScimCustomAttributes) -> String {
    let keys: BTreeMap<_, BTreeMap<_, BTreeSet<_>>> = attributes
        .iter()
        .map(|(schema, attrs)| {
            let fields = attrs
                .iter()
                .map(|(attribute, value)| {
                    let multi = value.is_array();
                    let values = value
                        .as_array()
                        .map_or(std::slice::from_ref(value), Vec::as_slice);
                    let keys = values
                        .iter()
                        .flat_map(|item| {
                            ScimCustomFilterKind::ALL
                                .into_iter()
                                .filter_map(move |kind| {
                                    kind.key(item).map(|key| with_shape(key, multi))
                                })
                        })
                        .collect();
                    (attribute, keys)
                })
                .collect();
            (schema, fields)
        })
        .collect();
    serde_json::json!(keys).to_string()
}

#[cfg(test)]
mod tests {
    use super::{ScimCustomFilterKind, ScimCustomFilterValue};
    use serde_json::Value;

    #[test]
    fn integer_negative_zero_matches_zero() {
        let negative_zero: Value = serde_json::from_str("-0").unwrap();
        let zero: Value = serde_json::from_str("0").unwrap();
        let filter =
            ScimCustomFilterValue::new(ScimCustomFilterKind::Integer, &negative_zero).unwrap();
        assert!(filter.matches(&zero));
    }

    #[test]
    fn decimal_equality_is_exact_and_representation_independent() {
        let equivalent: Value = serde_json::from_str("10000000000000000001e-20").unwrap();
        let stored: Value = serde_json::from_str("0.10000000000000000001").unwrap();
        let nearby: Value = serde_json::from_str("0.10000000000000000002").unwrap();
        let filter =
            ScimCustomFilterValue::new(ScimCustomFilterKind::Decimal, &equivalent).unwrap();
        assert!(filter.matches(&stored));
        assert!(!filter.matches(&nearby));
    }
}
