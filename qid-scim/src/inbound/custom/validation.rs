use super::*;

pub(crate) fn valid_scalar(ty: &str, value: &Value) -> bool {
    match ty {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "decimal" => value.is_number(),
        "dateTime" => value.as_str().is_some_and(|s| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).is_ok()
        }),
        "binary" => value.as_str().is_some_and(|s| {
            [
                general_purpose::STANDARD,
                general_purpose::STANDARD_NO_PAD,
                general_purpose::URL_SAFE,
                general_purpose::URL_SAFE_NO_PAD,
            ]
            .iter()
            .any(|engine| engine.decode(s).is_ok())
        }),
        "reference" => value.as_str().is_some_and(valid_reference),
        _ => false,
    }
}

pub(super) fn valid_value(attr: &CustomScimAttributeConfig, value: &Value) -> bool {
    let scalar = |value: &Value| valid_scalar(&attr.r#type, value);
    if attr.multi_valued {
        value
            .as_array()
            .is_some_and(|items| items.iter().all(scalar))
    } else {
        scalar(value)
    }
}

pub(super) fn valid_reference(reference: &str) -> bool {
    if reference.is_empty() {
        return false;
    }
    let mut bytes = reference.bytes();
    while let Some(ch) = bytes.next() {
        if ch == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|ch| ch.is_ascii_hexdigit())) {
                return false;
            }
        } else if !ch.is_ascii_alphanumeric() && !b"-._~:/?#[]@!$&'()*+,;=".contains(&ch) {
            return false;
        }
    }
    // Parse URI references without dereferencing them. A base is needed for
    // relative SCIM resource references such as /Users/123.
    use url::{ParseError, Url};
    match Url::parse(reference) {
        Ok(_) => true,
        Err(ParseError::RelativeUrlWithoutBase) => Url::parse("https://example.invalid/")
            .and_then(|base| base.join(reference))
            .is_ok(),
        Err(_) => false,
    }
}
