use super::*;
use serde_json::Value;

#[test]
fn integer_negative_zero_matches_zero() {
    let negative_zero: Value = serde_json::from_str("-0").unwrap();
    let zero: Value = serde_json::from_str("0").unwrap();
    let filter = ScimCustomFilterValue::new(ScimCustomFilterKind::Integer, &negative_zero).unwrap();
    assert!(filter.matches(&zero, true));
}

#[test]
fn decimal_equality_is_exact_and_representation_independent() {
    let equivalent: Value = serde_json::from_str("10000000000000000001e-20").unwrap();
    let stored: Value = serde_json::from_str("0.10000000000000000001").unwrap();
    let nearby: Value = serde_json::from_str("0.10000000000000000002").unwrap();
    let filter = ScimCustomFilterValue::new(ScimCustomFilterKind::Decimal, &equivalent).unwrap();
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
