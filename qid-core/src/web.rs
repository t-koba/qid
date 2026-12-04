//! Shared HTTP request helpers.

use axum::body::Bytes;
use axum::extract::FromRequest;
use axum::http::{HeaderMap, Request, header::AsHeaderName};
use serde::Deserialize;
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::fmt::Display;

use crate::error::{QidError, QidResult};

/// Deserialize a JSON value, rejecting duplicate object member names at any depth.
///
/// `serde_json::Value` silently keeps the last of duplicate members, which would
/// let one reader of a protocol message see different parameters than another.
pub fn parse_strict_json_value(slice: &[u8]) -> serde_json::Result<serde_json::Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(slice);
    let value = deserializer.deserialize_any(StrictValueVisitor)?;
    deserializer.end()?;
    Ok(value)
}

struct StrictValueVisitor;

impl<'de> DeserializeSeed<'de> for StrictValueVisitor {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate member names")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key_seed(JsonMapKey)? {
            let Some(key) = key else {
                let number = map.next_value::<String>()?;
                return number
                    .parse()
                    .map(serde_json::Value::Number)
                    .map_err(serde::de::Error::custom);
            };
            if object.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON member name: {key}"
                )));
            }
            object.insert(key, map.next_value_seed(StrictValueVisitor)?);
        }
        Ok(serde_json::Value::Object(object))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(StrictValueVisitor)? {
            values.push(value);
        }
        Ok(serde_json::Value::Array(values))
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }
}

// serde_json with arbitrary_precision delivers numbers outside the native
// integer range (and decimals) as synthetic one-entry maps. An actual JSON
// key visits the newtype; the synthetic key forwards to visit_borrowed_str.
// Never let an input object impersonate a number, including on conversion
// from this Value to a request type.
struct JsonMapKey;

impl<'de> DeserializeSeed<'de> for JsonMapKey {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_newtype_struct("JsonMapKey", self)
    }
}

impl<'de> Visitor<'de> for JsonMapKey {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON member name or serde_json number marker")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        let key = String::deserialize(de)?;
        Ok(Some(key))
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, key: &'de str) -> Result<Self::Value, E> {
        if key != "$serde_json::private::Number" {
            return Err(E::custom("invalid serde_json number marker"));
        }
        Ok(None)
    }
}

/// Return the sole value of a request header, failing closed when the field
/// set is ambiguous.
pub fn sole_header_value(
    headers: &HeaderMap,
    name: impl AsHeaderName + Display + Copy,
) -> QidResult<Option<&str>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(QidError::BadRequest {
            message: format!("multiple {name} headers are not allowed"),
        });
    }
    value.to_str().map(Some).map_err(|_| QidError::BadRequest {
        message: format!("{name} header is not valid UTF-8"),
    })
}

/// Match axum's JSON media-type rule: `application/json` or an
/// `application/*+json` structured suffix, with case-insensitive names.
pub fn is_json_media_type(value: &str) -> bool {
    let Ok(mime) = value.parse::<mime::Mime>() else {
        return false;
    };
    mime.type_() == mime::APPLICATION
        && ((mime.subtype() == mime::JSON && mime.suffix().is_none())
            || mime.suffix() == Some(mime::JSON))
}

/// Require a JSON object body.
///
/// A JSON array is deserialized positionally onto the fields of a derived
/// struct, so a body like `["chosen-id", "value"]` would fill a client-chosen
/// identifier. Only an object is accepted.
pub fn require_json_object(raw: &serde_json::Value, description: &str) -> Result<(), QidError> {
    if raw.is_object() {
        Ok(())
    } else {
        Err(QidError::BadRequest {
            message: format!("{description} must be a JSON object"),
        })
    }
}

/// A JSON request body that must be a JSON object.
///
/// A JSON array is deserialized positionally onto the fields of a derived
/// struct, so a body like `["chosen-id", "value"]` would fill a client-chosen
/// identifier. Only an object is accepted here.
#[derive(Debug)]
pub struct JsonObject<T>(pub T);

impl<T> std::ops::Deref for JsonObject<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

#[axum::async_trait]
impl<T, S> FromRequest<S> for JsonObject<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = QidError;

    async fn from_request(
        req: Request<axum::body::Body>,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        let media_type = sole_header_value(&parts.headers, "content-type")?
            .ok_or_else(|| QidError::BadRequest {
                message: "application/json required".to_string(),
            })?
            .to_owned();
        if !is_json_media_type(&media_type) {
            return Err(QidError::BadRequest {
                message: "application/json required".to_string(),
            });
        }
        let req = Request::from_parts(parts, body);
        let bytes =
            Bytes::from_request(req, state)
                .await
                .map_err(|error| QidError::BadRequest {
                    message: format!("the request body could not be read: {error}"),
                })?;
        let body = serde_json::from_value(parse_json_object(&bytes)?).map_err(|error| {
            QidError::BadRequest {
                message: format!("the request body does not match the expected shape: {error}"),
            }
        })?;
        Ok(JsonObject(body))
    }
}

/// Parse an already buffered JSON body, rejecting duplicate members and
/// non-object roots. The caller handles media type and byte limits.
pub fn parse_json_object(bytes: &[u8]) -> Result<serde_json::Value, QidError> {
    let value = parse_strict_json_value(bytes).map_err(|error| QidError::BadRequest {
        message: format!("the request body is not valid JSON: {error}"),
    })?;
    require_json_object(&value, "the request body")?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::parse_strict_json_value;

    #[test]
    fn exact_numbers_preserve_arbitrary_json_objects() {
        let number = "9007199254740992.000000000000000001";
        let nested = format!(r#"{{"values":[{number}]}}"#);
        let parsed = parse_strict_json_value(nested.as_bytes()).unwrap();
        assert_eq!(parsed["values"][0].as_number().unwrap().as_str(), number);

        let object =
            parse_strict_json_value(br#"{"value":{"$serde_json::private::Number":"1.0"}}"#)
                .unwrap();
        assert_eq!(object["value"]["$serde_json::private::Number"], "1.0");
    }

    #[test]
    fn rejects_duplicate_root_member() {
        let error = parse_strict_json_value(br#"{"client_id":"one","client_id":"two"}"#)
            .expect_err("a duplicate root member is rejected");
        assert!(
            error
                .to_string()
                .contains("duplicate JSON member name: client_id"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_escaped_duplicate_member_name() {
        let error = parse_strict_json_value(br#"{"sub":"x","\u0073ub":"y"}"#)
            .expect_err("an escaped spelling of the same member is a duplicate");
        assert!(
            error
                .to_string()
                .contains("duplicate JSON member name: sub"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_duplicate_nested_member() {
        let error = parse_strict_json_value(br#"{"claims":{"acr":"one","acr":"two"}}"#)
            .expect_err("a duplicate nested member is rejected");
        assert!(
            error
                .to_string()
                .contains("duplicate JSON member name: acr"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_duplicate_member_in_array_element() {
        let error = parse_strict_json_value(br#"{"items":[{"type":"one","type":"two"}]}"#)
            .expect_err("a duplicate member inside an array is rejected");
        assert!(
            error
                .to_string()
                .contains("duplicate JSON member name: type"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn preserves_unique_members_independent_of_order() {
        let left = parse_strict_json_value(br#"{"a":1,"nested":{"x":true,"y":[1,"two",null]}}"#)
            .expect("unique members are accepted");
        let right = parse_strict_json_value(br#"{"nested":{"y":[1,"two",null],"x":true},"a":1}"#)
            .expect("unique members are accepted");
        assert_eq!(left, right);
        assert_eq!(left["a"], 1);
        assert_eq!(left["nested"]["x"], true);
        assert_eq!(left["nested"]["y"][1], "two");
        assert!(left["nested"]["y"][2].is_null());
    }
}

#[cfg(test)]
mod media_type_tests {
    use super::{JsonObject, is_json_media_type};
    use axum::body::Body;
    use axum::extract::FromRequest;
    use axum::http::{HeaderValue, Request, header::CONTENT_TYPE};

    #[tokio::test]
    async fn json_object_requires_a_json_media_type() {
        for (media_type, accepted) in [
            ("application/json", true),
            ("Application/SCIM+JSON; charset=utf-8", true),
            ("text/plain", false),
            ("application/+json", false),
            (" application/json", false),
            ("application/json ", false),
            ("application/json; charset=utf-8;=", false),
            ("application/foo+json; charset", false),
        ] {
            let mut request = Request::new(Body::from(r#"{"ok":true}"#));
            request
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_str(media_type).unwrap());
            let result = JsonObject::<serde_json::Value>::from_request(request, &()).await;
            assert_eq!(result.is_ok(), accepted, "media type: {media_type}");
        }
    }

    #[tokio::test]
    async fn json_object_rejects_missing_and_ambiguous_media_types() {
        let missing = JsonObject::<serde_json::Value>::from_request(
            Request::new(Body::from(r#"{"ok":true}"#)),
            &(),
        )
        .await
        .expect_err("missing Content-Type must fail closed");
        assert!(missing.to_string().contains("application/json required"));

        let mut request = Request::new(Body::from(r#"{"ok":true}"#));
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        request
            .headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let ambiguous = JsonObject::<serde_json::Value>::from_request(request, &())
            .await
            .expect_err("duplicate Content-Type must fail closed");
        assert!(
            ambiguous
                .to_string()
                .contains("multiple content-type headers")
        );
    }

    #[test]
    fn json_media_type_matches_axum_case_insensitively() {
        assert!(is_json_media_type("APPLICATION/JSON"));
        assert!(is_json_media_type("application/scim+json"));
        assert!(is_json_media_type("application/scim+json;charset=utf-8"));
        assert!(!is_json_media_type("application/jsonx"));
        assert!(!is_json_media_type("application/json+foo"));
        assert!(!is_json_media_type("text/json"));
    }

    #[test]
    fn json_media_type_rejects_malformed_values() {
        for value in [
            "application/+json",
            " application/json",
            "application/json ",
            "application/json; charset=utf-8;=",
            "application/foo+json; charset",
        ] {
            assert!(!is_json_media_type(value), "media type: {value}");
        }
    }
}
