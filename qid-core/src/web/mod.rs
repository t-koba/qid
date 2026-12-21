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
mod tests;

#[cfg(test)]
mod media_type_tests;
