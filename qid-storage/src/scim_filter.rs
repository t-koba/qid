use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use caseless::Caseless;
use num_bigint::BigInt;
use qid_core::models::ScimCustomAttributes;
use serde_json::{Number, Value};
use unicode_normalization::UnicodeNormalization;

use crate::ScimSubstring;

pub(crate) fn string_key(case_exact: bool, text: &str) -> Cow<'_, str> {
    if case_exact {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.chars().nfd().default_case_fold().nfd().collect())
    }
}

/// The stored membership JSON is authoritative; only string values contribute keys.
pub(crate) fn member_values(members: &Value) -> impl Iterator<Item = &str> {
    members
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|member| member.get("value")?.as_str())
}

pub(crate) fn caseless_equality_key(value: &str) -> Vec<u8> {
    string_key(false, value).into_owned().into_bytes()
}

impl ScimSubstring {
    pub(crate) fn matches(self, stored: Option<&str>, case_exact: bool, literal: &str) -> bool {
        stored
            .filter(|stored| !stored.is_empty())
            .is_some_and(|stored| {
                self.matches_key(
                    &string_key(case_exact, stored),
                    &string_key(case_exact, literal),
                )
            })
    }

    fn matches_key(self, stored: &str, key: &str) -> bool {
        match self {
            Self::Contains => stored.contains(key),
            Self::StartsWith => stored.starts_with(key),
            Self::EndsWith => stored.ends_with(key),
        }
    }
}

/// Root Unicode collation, ignoring case but retaining accent distinctions.
/// Keep this projection separate from matching and account identity.
pub(crate) fn caseless_sort_key(value: &str) -> Vec<u8> {
    use icu_collator::{
        Collator, CollatorBorrowed,
        options::{CollatorOptions, Strength},
    };
    #[expect(
        clippy::expect_used,
        reason = "the compiled data contains the fixed root locale"
    )]
    static COLLATOR: std::sync::LazyLock<CollatorBorrowed<'static>> =
        std::sync::LazyLock::new(|| {
            let mut options = CollatorOptions::default();
            options.strength = Some(Strength::Secondary);
            Collator::try_new(Default::default(), options).expect("compiled-in root collation data")
        });
    let mut key = Vec::new();
    let Ok(()) = COLLATOR.write_sort_key_to(&string_key(false, value), &mut key);
    key
}

pub(crate) fn matches_caseless(stored: Option<&str>, literal: &str, equal: bool) -> bool {
    stored.is_some_and(|stored| {
        (equal || !stored.is_empty())
            && (string_key(false, stored) == string_key(false, literal)) == equal
    })
}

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

    pub fn numeric(self) -> Option<ScimNumericKind> {
        match self {
            Self::Integer => Some(ScimNumericKind::Integer),
            Self::Decimal => Some(ScimNumericKind::Decimal),
            _ => None,
        }
    }

    fn key(self, value: &Value) -> Option<String> {
        // Encode string contents as JSON strings inside the token to escape NUL
        // without aliasing a literal escape. Both SQL engines can compare the
        // resulting text without interpreting the original JSON scalar.
        Some(match self {
            Self::ExactString => format!("s{}", serde_json::json!(value.as_str()?)),
            Self::CaselessString => {
                let folded = string_key(false, value.as_str()?);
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

    fn matches(&self, candidate: &Value, equal: bool) -> bool {
        self.kind
            .key(candidate)
            .is_some_and(|key| (key == self.key) == equal)
    }

    pub(crate) fn sql_key(&self, multi_valued: bool) -> String {
        with_shape(self.key.clone(), multi_valued)
    }

    pub(crate) fn sql_prefix(&self, multi_valued: bool) -> String {
        // Every key starts with a one-byte type tag, after the optional array tag.
        with_shape(self.key[..1].into(), multi_valued)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ScimNumericKind {
    Integer,
    Decimal,
}

impl ScimNumericKind {
    const ALL: [Self; 2] = [Self::Integer, Self::Decimal];

    fn key(self, value: &Value) -> Option<String> {
        let number = value.as_number()?;
        if matches!(self, Self::Integer) && !(number.is_i64() || number.is_u64()) {
            return None;
        }
        numeric_order_key(number)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Decimal => "decimal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScimNumericComparison {
    Gt,
    Ge,
    Lt,
    Le,
}

impl ScimNumericComparison {
    pub(crate) fn bound(self) -> &'static str {
        match self {
            Self::Gt | Self::Ge => "max",
            Self::Lt | Self::Le => "min",
        }
    }

    pub(crate) fn sql_operator(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
        }
    }
}

/// Exact, typed numeric literal for a single range atom.
#[derive(Debug)]
pub struct ScimNumericFilter {
    pub(crate) kind: ScimNumericKind,
    pub(crate) comparison: ScimNumericComparison,
    pub(crate) key: String,
}

impl ScimNumericFilter {
    pub fn new(
        kind: ScimNumericKind,
        comparison: ScimNumericComparison,
        value: &Value,
    ) -> Option<Self> {
        Some(Self {
            kind,
            comparison,
            key: kind.key(value)?,
        })
    }

    fn matches(&self, value: &Value) -> bool {
        self.kind
            .key(value)
            .is_some_and(|key| match self.comparison {
                ScimNumericComparison::Gt => key > self.key,
                ScimNumericComparison::Ge => key >= self.key,
                ScimNumericComparison::Lt => key < self.key,
                ScimNumericComparison::Le => key <= self.key,
            })
    }
}

/// Substring atom with the same canonical caseless form as custom equality.
#[derive(Debug)]
pub struct ScimCustomSubstringFilter {
    pub(crate) comparison: ScimSubstring,
    case_exact: bool,
    pub(crate) key: String,
}

impl ScimCustomSubstringFilter {
    pub fn new(comparison: ScimSubstring, case_exact: bool, literal: &str) -> Self {
        Self {
            comparison,
            case_exact,
            key: string_key(case_exact, literal).into_owned(),
        }
    }

    pub(crate) fn mode(&self) -> &'static str {
        string_mode(self.case_exact)
    }

    fn matches(&self, value: &Value) -> bool {
        value
            .as_str()
            .filter(|value| !value.is_empty())
            .is_some_and(|value| {
                self.comparison
                    .matches_key(&string_key(self.case_exact, value), &self.key)
            })
    }
}

fn string_mode(case_exact: bool) -> &'static str {
    if case_exact { "exact" } else { "caseless" }
}

/// Predicate for a readable, flat primitive custom attribute.
#[derive(Debug)]
pub enum ScimCustomFilter {
    Eq(ScimCustomFilterValue),
    Ne(ScimCustomFilterValue),
    Range(ScimNumericFilter),
    Substring(ScimCustomSubstringFilter),
    Present,
}

impl ScimCustomFilter {
    pub(crate) fn matches(&self, stored: &Value, multi_valued: bool) -> bool {
        let matches = |value: &Value| match self {
            Self::Eq(expected) => expected.matches(value, true),
            Self::Ne(expected) => expected.matches(value, false),
            Self::Range(filter) => filter.matches(value),
            Self::Substring(filter) => filter.matches(value),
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
}

fn with_shape(mut key: String, multi_valued: bool) -> String {
    if multi_valued {
        key.insert(0, 'a');
    }
    key
}

// Shared normalization for equality and order. An empty coefficient marks zero.
fn decimal_parts(number: &Number) -> Option<(bool, String, BigInt)> {
    let raw = number.as_str();
    let (mantissa, exponent) = raw.split_once(['e', 'E']).unwrap_or((raw, "0"));
    let (negative, mantissa) = mantissa
        .strip_prefix('-')
        .map_or((false, mantissa), |m| (true, m));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits = format!("{whole}{fraction}");
    let leading = digits.len() - digits.trim_start_matches('0').len();
    if leading == digits.len() {
        digits.clear();
        return Some((false, digits, BigInt::default()));
    }
    let end = digits.trim_end_matches('0').len();
    let exponent = exponent.parse::<BigInt>().ok()? + (digits.len() - end) - fraction.len();
    digits.truncate(end);
    if leading != 0 {
        digits.drain(..leading);
    }
    Some((negative, digits, exponent))
}

fn decimal_key(number: &Number) -> Option<String> {
    let (negative, coefficient, exponent) = decimal_parts(number)?;
    if coefficient.is_empty() {
        return Some("d0".into());
    }
    let sign = if negative { "-" } else { "" };
    Some(format!("d{sign}{coefficient}e{exponent}"))
}

fn invert(ascii: &str) -> impl Iterator<Item = char> + '_ {
    ascii.bytes().map(|byte| char::from(105 - byte))
}

fn signed_exponent_key(exponent: &BigInt) -> String {
    let digits = exponent.magnitude().to_str_radix(10);
    let unsigned: String = std::iter::repeat_n('1', digits.len())
        .chain(['0'])
        .chain(digits.chars())
        .collect();
    if exponent.sign() == num_bigint::Sign::Minus {
        std::iter::once('0').chain(invert(&unsigned)).collect()
    } else {
        format!("1{unsigned}")
    }
}

// Lexical ASCII order tracks magnitude by adjusted exponent, then coefficient.
// '/' sorts before digits (a coefficient prefix is smaller for positives), and
// also allows inversion to reverse that order for negatives. Exponents are
// encoded as digits, never expanded into a power of ten.
fn numeric_order_key(number: &Number) -> Option<String> {
    let (negative, coefficient, exponent) = decimal_parts(number)?;
    if coefficient.is_empty() {
        return Some("1".into());
    }
    let adjusted = exponent + (coefficient.len() - 1);
    let magnitude = format!("{}{coefficient}/", signed_exponent_key(&adjusted));
    if negative {
        Some(std::iter::once('0').chain(invert(&magnitude)).collect())
    } else {
        Some(format!("2{magnitude}"))
    }
}

fn candidates(value: &Value) -> &[Value] {
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
}

pub(crate) fn value_shape(multi: bool) -> &'static str {
    if multi { "multi" } else { "single" }
}

/// Store only extrema for each eligible kind and shape: each range atom
/// independently asks whether ANY element satisfies its comparison.
pub(crate) fn numeric_bounds(attributes: &ScimCustomAttributes) -> String {
    let mut schemas = serde_json::Map::new();
    for (schema, attributes) in attributes {
        let mut fields = serde_json::Map::new();
        for (attribute, value) in attributes {
            let mut kinds = serde_json::Map::new();
            let shape = value_shape(value.is_array());
            for kind in ScimNumericKind::ALL {
                let mut keys = candidates(value).iter().filter_map(|item| kind.key(item));
                if let Some(first) = keys.next() {
                    let (min, max) = keys.fold((first.clone(), first), |(min, max), key| {
                        if key < min {
                            (key, max)
                        } else {
                            (min, max.max(key))
                        }
                    });
                    kinds.insert(
                        kind.name().into(),
                        serde_json::json!({shape: {"min": min, "max": max}}),
                    );
                }
            }
            if !kinds.is_empty() {
                fields.insert(attribute.clone(), Value::Object(kinds));
            }
        }
        if !fields.is_empty() {
            schemas.insert(schema.clone(), Value::Object(fields));
        }
    }
    Value::Object(schemas).to_string()
}

/// Project only strings, in both case modes so schema changes need no rewrite.
/// Hex preserves decoded bytes (including NUL) in JSON on both SQL engines;
/// predicates decode it before comparing to avoid matching inside an escape.
pub(crate) fn substring_keys(attributes: &ScimCustomAttributes) -> String {
    let mut schemas = serde_json::Map::new();
    for (schema, attributes) in attributes {
        let mut fields = serde_json::Map::new();
        for (attribute, value) in attributes {
            let strings: BTreeSet<_> = candidates(value)
                .iter()
                .filter_map(Value::as_str)
                .filter(|text| !text.is_empty())
                .collect();
            if strings.is_empty() {
                continue;
            }
            let keys: BTreeMap<_, BTreeSet<_>> = [true, false]
                .into_iter()
                .map(|case_exact| {
                    let keys = strings
                        .iter()
                        .map(|text| hex::encode(string_key(case_exact, text).as_bytes()))
                        .collect();
                    (string_mode(case_exact), keys)
                })
                .collect();
            fields.insert(
                attribute.clone(),
                serde_json::json!({value_shape(value.is_array()): keys}),
            );
        }
        if !fields.is_empty() {
            schemas.insert(schema.clone(), Value::Object(fields));
        }
    }
    Value::Object(schemas).to_string()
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
                    let keys = candidates(value)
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
    use super::*;
    use serde_json::Value;

    #[test]
    fn integer_negative_zero_matches_zero() {
        let negative_zero: Value = serde_json::from_str("-0").unwrap();
        let zero: Value = serde_json::from_str("0").unwrap();
        let filter =
            ScimCustomFilterValue::new(ScimCustomFilterKind::Integer, &negative_zero).unwrap();
        assert!(filter.matches(&zero, true));
    }

    #[test]
    fn decimal_equality_is_exact_and_representation_independent() {
        let equivalent: Value = serde_json::from_str("10000000000000000001e-20").unwrap();
        let stored: Value = serde_json::from_str("0.10000000000000000001").unwrap();
        let nearby: Value = serde_json::from_str("0.10000000000000000002").unwrap();
        let filter =
            ScimCustomFilterValue::new(ScimCustomFilterKind::Decimal, &equivalent).unwrap();
        assert!(filter.matches(&stored, true));
        assert!(!filter.matches(&nearby, true));
    }

    fn order_key(raw: &str) -> String {
        ScimNumericKind::Decimal
            .key(&serde_json::from_str(raw).unwrap())
            .unwrap()
    }

    #[test]
    fn numeric_order_covers_sign_prefixes_and_unbounded_exponents() {
        let exponents = [
            "-100000000000000000000",
            "-100",
            "-99",
            "-10",
            "-9",
            "-1",
            "0",
            "1",
            "9",
            "10",
            "99",
            "100",
            "100000000000000000000",
        ];
        for pair in exponents.windows(2) {
            let [a, b] = pair else { unreachable!() };
            assert!(
                signed_exponent_key(&a.parse().unwrap()) < signed_exponent_key(&b.parse().unwrap()),
                "{pair:?}"
            );
        }
        let huge = "9".repeat(1300);
        let values = [
            format!("-1e{huge}"),
            "-1e100".into(),
            "-1e99".into(),
            "-9223372036854775808".into(),
            "-9200000000000000000".into(),
            "-1.23001".into(),
            "-1.23".into(),
            "-1.2".into(),
            "-1".into(),
            "-1e-9".into(),
            "-1e-10".into(),
            "-1e-99".into(),
            "-1e-100".into(),
            format!("-1e-{huge}"),
            "0".into(),
            format!("1e-{huge}"),
            "1e-100".into(),
            "1e-99".into(),
            "1e-10".into(),
            "1e-9".into(),
            "1".into(),
            "1.2".into(),
            "1.23".into(),
            "1.23001".into(),
            "18446744073709551614".into(),
            "18446744073709551615".into(),
            "1e99".into(),
            "1e100".into(),
            format!("1e{huge}"),
        ];
        for pair in values.windows(2) {
            assert!(order_key(&pair[0]) < order_key(&pair[1]), "{pair:?}");
        }
        assert!(order_key(&format!("1e{huge}")).len() < 3 * huge.len());
        for spellings in [
            vec!["0", "-0", "0.0", "-0.000e+98765432109876543210"],
            vec!["1", "1.0", "0.00010E+0004", "1000e-3"],
            vec!["-1.230", "-12300E-4", "-0.0123e2"],
            vec!["1e1000000000000000000000", "10e999999999999999999999"],
            vec!["1e-1000000000000000000000", "0.1e-999999999999999999999"],
        ] {
            for spelling in &spellings[1..] {
                assert_eq!(
                    order_key(spelling),
                    order_key(spellings[0]),
                    "{spellings:?}"
                );
            }
        }
        for value in [serde_json::json!(i64::MIN), serde_json::json!(u64::MAX)] {
            assert_eq!(
                ScimNumericKind::Integer.key(&value),
                ScimNumericKind::Decimal.key(&value)
            );
        }
    }

    #[test]
    fn numeric_order_agrees_with_exact_fixed_point_for_random_spellings() {
        let mut state = 0x903a_1fbe_8364_8349_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut sample = || {
            let coefficient = (next() % 1_000_000_000) as i128;
            let sign = if next() % 2 == 0 { -1 } else { 1 };
            let exponent = (next() % 25) as i32 - 12;
            let raw = format!(
                "{}{}.{:06}{}E{exponent:+05}",
                if sign < 0 { "-" } else { "" },
                coefficient / 1_000_000,
                coefficient % 1_000_000,
                "0".repeat((next() % 5) as usize)
            );
            let key = order_key(&raw);
            let equivalent = format!("{}e{}", sign * coefficient, exponent - 6);
            assert_eq!(key, order_key(&equivalent), "{raw} != {equivalent}");
            (
                sign * coefficient * 10_i128.pow((exponent + 12) as u32),
                key,
            )
        };
        for _ in 0..5000 {
            let (a, a_key) = sample();
            let (b, b_key) = sample();
            assert_eq!(a.cmp(&b), a_key.cmp(&b_key), "{a} vs {b}");
        }
    }
}
