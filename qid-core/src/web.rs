//! Shared HTTP request helpers.

use axum::body::Bytes;
use axum::extract::FromRequest;
use axum::http::{HeaderMap, Request, header::AsHeaderName};
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::{
    any::{Any, TypeId},
    collections::{BTreeMap, HashMap},
    fmt::{self, Display},
};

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

    fn visit_i128<E: serde::de::Error>(self, value: i128) -> Result<Self::Value, E> {
        value
            .to_string()
            .parse()
            .map(serde_json::Value::Number)
            .map_err(serde::de::Error::custom)
    }

    fn visit_u128<E: serde::de::Error>(self, value: u128) -> Result<Self::Value, E> {
        value
            .to_string()
            .parse()
            .map(serde_json::Value::Number)
            .map_err(serde::de::Error::custom)
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("non-finite number is not valid JSON"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(value))
    }

    fn visit_borrowed_bytes<E: serde::de::Error>(self, value: &'de [u8]) -> Result<Self::Value, E> {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::Bytes(value),
            &self,
        ))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        StrictValueVisitor.deserialize(deserializer)
    }
}

// serde_json with arbitrary_precision delivers numbers outside the native
// integer range (and decimals) as synthetic one-entry maps. An actual JSON
// key visits the newtype; the synthetic key forwards to visit_borrowed_str.
// This distinction must be preserved when handing off the parsed Value.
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

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<Self::Value, E> {
        if key != "$serde_json::private::Number" {
            return Err(E::custom("invalid serde_json number marker"));
        }
        Ok(None)
    }

    fn visit_string<E: serde::de::Error>(self, key: String) -> Result<Self::Value, E> {
        if key != "$serde_json::private::Number" {
            return Err(E::custom("invalid serde_json number marker"));
        }
        Ok(None)
    }
}

/// A JSON value that preserves marker-shaped objects.
///
/// `serde_json::Value` with `arbitrary_precision` interprets a single-entry
/// map named `$serde_json::private::Number` as a number, even when the input
/// contained a real object. Deserializing user-controlled `Value` fields
/// through that path would turn `{"$serde_json::private::Number":"1.0"}` into
/// `1.0`. This wrapper reuses the strict duplicate-rejecting visitor, which
/// distinguishes a real object key (newtype) from the synthetic number marker
/// (borrowed string), so actual objects survive at any depth without
/// disabling `arbitrary_precision`, renaming keys, or normalizing numbers.
#[derive(Debug, Clone, PartialEq)]
pub struct PreservedValue(pub serde_json::Value);

impl Serialize for PreservedValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PreservedValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        StrictValueVisitor
            .deserialize(deserializer)
            .map(PreservedValue)
    }
}

impl From<PreservedValue> for serde_json::Value {
    fn from(value: PreservedValue) -> Self {
        value.0
    }
}

impl From<serde_json::Value> for PreservedValue {
    fn from(value: serde_json::Value) -> Self {
        Self(value)
    }
}

/// Deserialize a user-controlled `serde_json::Value` field while preserving
/// real `$serde_json::private::Number` objects and exact numbers.
pub fn deserialize_preserved_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<serde_json::Value, D::Error> {
    PreservedValue::deserialize(deserializer).map(|value| value.0)
}

/// Deserialize an optional user-controlled `serde_json::Value` field while
/// preserving real marker-shaped objects.
pub fn deserialize_optional_preserved_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    Option::<PreservedValue>::deserialize(deserializer).map(|value| value.map(|value| value.0))
}

/// Deserialize a `HashMap<String, Value>` field while preserving real
/// marker-shaped objects at any depth.
pub fn deserialize_preserved_string_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, serde_json::Value>, D::Error> {
    HashMap::<String, PreservedValue>::deserialize(deserializer)
        .map(|map| map.into_iter().map(|(key, value)| (key, value.0)).collect())
}

/// Deserialize a `BTreeMap<String, Value>` field while preserving real
/// marker-shaped objects at any depth.
pub fn deserialize_preserved_btree_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, serde_json::Value>, D::Error> {
    BTreeMap::<String, PreservedValue>::deserialize(deserializer)
        .map(|map| map.into_iter().map(|(key, value)| (key, value.0)).collect())
}

/// Deserialize an optional `HashMap<String, Value>` field while preserving
/// real marker-shaped objects.
pub fn deserialize_optional_preserved_string_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<HashMap<String, serde_json::Value>>, D::Error> {
    Option::<HashMap<String, PreservedValue>>::deserialize(deserializer)
        .map(|map| map.map(|map| map.into_iter().map(|(key, value)| (key, value.0)).collect()))
}

/// Deserialize an optional `BTreeMap<String, Value>` field while preserving
/// real marker-shaped objects.
pub fn deserialize_optional_preserved_btree_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, serde_json::Value>>, D::Error> {
    Option::<BTreeMap<String, PreservedValue>>::deserialize(deserializer)
        .map(|map| map.map(|map| map.into_iter().map(|(key, value)| (key, value.0)).collect()))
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
/// `JsonObject<serde_json::Value>` returns the strictly parsed tree directly
/// rather than deserializing it again. Typed bodies are validated strictly
/// (duplicate members rejected at every depth, object root required) and then
/// deserialized from the original bytes so exact numbers survive. Any
/// user-controlled `serde_json::Value` field in a typed request must use one
/// of the `deserialize_preserved_*` adapters (or `PreservedValue`) so a real
/// `{"$serde_json::private::Number": ...}` object is not mistaken for
/// serde_json's internal number representation.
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
    T: DeserializeOwned + 'static,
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
        let value = parse_json_object(&bytes)?;
        // Deserializing a Value back into Value can interpret an actual map
        // as serde_json's private number representation. Return the parsed
        // tree as-is for untyped bodies. Typed bodies are deserialized from
        // the original bytes after strict validation so exact numbers survive;
        // their `Value` fields still need `deserialize_preserved_*` adapters to
        // keep real marker-shaped objects.
        if TypeId::of::<T>() == TypeId::of::<serde_json::Value>() {
            let value: Box<dyn Any> = Box::new(value);
            return value
                .downcast::<T>()
                .map(|value| JsonObject(*value))
                .map_err(|_| QidError::Internal {
                    message: "JSON object extractor type mismatch".to_string(),
                });
        }
        let body = serde_json::from_slice::<T>(&bytes).map_err(|error| QidError::BadRequest {
            message: format!("the request body does not match the expected shape: {error}"),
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

    #[tokio::test]
    async fn json_object_extractor_preserves_nested_objects_and_exact_numbers() {
        use super::JsonObject;
        use axum::{body::Body, extract::FromRequest, http::Request};

        let number = "9007199254740992.000000000000000001";
        let request = Request::builder()
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"values":[{{"$serde_json::private::Number":"1.0"}},{number}]}}"#
            )))
            .unwrap();
        let JsonObject(value) = JsonObject::<serde_json::Value>::from_request(request, &())
            .await
            .unwrap();
        assert_eq!(value["values"][0]["$serde_json::private::Number"], "1.0");
        assert_eq!(value["values"][1].as_number().unwrap().as_str(), number);
    }

    #[tokio::test]
    async fn typed_value_fields_preserve_marker_shaped_objects() {
        use super::JsonObject;
        use axum::{body::Body, extract::FromRequest, http::Request};
        use std::collections::{BTreeMap, HashMap};

        #[derive(Debug, serde::Deserialize)]
        struct TypedProbe {
            #[serde(deserialize_with = "crate::web::deserialize_preserved_value")]
            raw: serde_json::Value,
            #[serde(
                default,
                deserialize_with = "crate::web::deserialize_preserved_string_map"
            )]
            context: HashMap<String, serde_json::Value>,
            #[serde(
                default,
                deserialize_with = "crate::web::deserialize_preserved_btree_map"
            )]
            profile: BTreeMap<String, serde_json::Value>,
            #[serde(
                default,
                deserialize_with = "crate::web::deserialize_optional_preserved_value"
            )]
            maybe: Option<serde_json::Value>,
            #[serde(default, deserialize_with = "crate::web::deserialize_preserved_value")]
            exact: serde_json::Value,
        }

        let exact = "9007199254740992.000000000000000001";
        let body = format!(
            r#"{{"raw":{{"$serde_json::private::Number":"1.0"}},"context":{{"k":{{"$serde_json::private::Number":"1.0"}}}},"profile":{{"p":{{"$serde_json::private::Number":"1.0"}}}},"maybe":{{"$serde_json::private::Number":"1.0"}},"exact":{exact}}}"#
        );
        let request = Request::builder()
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let JsonObject(probe) = JsonObject::<TypedProbe>::from_request(request, &())
            .await
            .expect("typed body with marker objects is accepted");
        for value in [
            &probe.raw,
            &probe.context["k"],
            &probe.profile["p"],
            probe.maybe.as_ref().expect("optional marker survives"),
        ] {
            assert!(
                value.is_object(),
                "marker-shaped object must survive as object, got {value}"
            );
            assert_eq!(value["$serde_json::private::Number"], "1.0");
        }
        assert_eq!(
            probe.exact.as_number().unwrap().as_str(),
            exact,
            "exact decimal literal must survive without normalization"
        );
    }

    #[test]
    fn preserved_value_survives_marker_from_bytes_and_from_value() {
        use super::PreservedValue;

        let marker = br#"{"$serde_json::private::Number":"1.0"}"#;
        let from_bytes: PreservedValue =
            serde_json::from_slice(marker).expect("marker object from bytes");
        assert!(from_bytes.0.is_object());
        assert_eq!(from_bytes.0["$serde_json::private::Number"], "1.0");

        let strict = super::parse_strict_json_value(marker).unwrap();
        assert!(strict.is_object());
        let from_value: PreservedValue =
            serde_json::from_value(strict).expect("marker object from Value");
        assert!(from_value.0.is_object());
        assert_eq!(from_value.0["$serde_json::private::Number"], "1.0");

        let exact = b"9007199254740992.000000000000000001";
        let number: PreservedValue = serde_json::from_slice(exact).unwrap();
        assert_eq!(
            number.0.as_number().unwrap().as_str(),
            "9007199254740992.000000000000000001"
        );
    }

    #[tokio::test]
    async fn typed_extractor_rejects_duplicates_and_array_roots() {
        use super::JsonObject;
        use axum::{body::Body, extract::FromRequest, http::Request};
        use serde::Deserialize;

        #[derive(Debug, Deserialize)]
        struct Probe {
            #[allow(dead_code)]
            email: String,
        }

        let duplicate = Request::builder()
            .header("content-type", "application/json")
            .body(Body::from(r#"{"email":"a","email":"b"}"#))
            .unwrap();
        let error = JsonObject::<Probe>::from_request(duplicate, &())
            .await
            .expect_err("duplicate member must be rejected");
        assert!(
            error.to_string().contains("duplicate JSON member name"),
            "unexpected error: {error}"
        );

        let array = Request::builder()
            .header("content-type", "application/json")
            .body(Body::from(r#"["chosen-id","a@example.com"]"#))
            .unwrap();
        let error = JsonObject::<Probe>::from_request(array, &())
            .await
            .expect_err("array root must be rejected");
        assert!(
            error.to_string().contains("must be a JSON object"),
            "unexpected error: {error}"
        );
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
