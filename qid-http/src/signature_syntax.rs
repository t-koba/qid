//! Strict RFC 9421 / RFC 8941 wire syntax for HTTP message signatures.
//!
//! Single owner for the `Signature-Input`, `Signature` and `Content-Digest`
//! structured-field syntax shared by the OAuth signed-ingress profile and
//! the AAuth signed-agent profile. This module parses syntax only via
//! [`sfv`] (RFC 8941 mode); profile policy stays with the callers: each
//! profile keeps its own algorithm identifiers, covered-component
//! requirements, key trust, freshness rules and rejection mapping, so the
//! profiles never accept the same requests through this module.
//!
//! Notes:
//!
//! - Parsing uses `sfv::Parser::with_version(sfv::Version::Rfc8941)`; quoted
//!   `;`/`,` and nesting never split members.
//! - Duplicate dictionary and parameter keys are last-value-wins per
//!   RFC 8941; this module does not reimplement the grammar to reject them.
//! - `Signature` and `Content-Digest` values must be byte sequences; `sfv`
//!   already decodes standard base64 with indifferent padding.
//! - `Signature-Input` `created`/`expires` must be integers and `alg`/`keyid`
//!   must be strings.
//! - The canonical `@signature-params` text comes from the parsed/serialized
//!   SF model, not from slicing the input.

use sfv::{BareItem, Dictionary, FieldType, ListEntry, Parser, Version};

/// How shared-syntax parsing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// The field is not well-formed structured syntax.
    Malformed,
    /// A well-formed byte sequence is not valid standard base64.
    Encoding,
}

/// A shared-syntax parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    kind: SyntaxErrorKind,
    message: String,
}

impl SyntaxError {
    fn malformed(message: impl Into<String>) -> Self {
        Self {
            kind: SyntaxErrorKind::Malformed,
            message: message.into(),
        }
    }

    fn encoding(message: impl Into<String>) -> Self {
        Self {
            kind: SyntaxErrorKind::Encoding,
            message: message.into(),
        }
    }

    /// What failed: structural or encoding.
    pub fn kind(&self) -> SyntaxErrorKind {
        self.kind
    }

    /// Human-readable detail; callers surface these as denial diagnostics.
    pub fn into_message(self) -> String {
        self.message
    }
}

impl std::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(f)
    }
}

impl std::error::Error for SyntaxError {}

/// One covered-component reference inside a `Signature-Input` inner list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureComponent {
    /// Component identifier text (for example `@method`).
    pub name: String,
    /// Whether the item carried `;` parameters. The profiles in this
    /// workspace only cover bare components, so callers reject these.
    pub has_parameters: bool,
}

/// One parsed `Signature-Input` dictionary member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInputEntry {
    /// Signature label (dictionary key).
    pub label: String,
    /// Covered components in listed order.
    pub components: Vec<SignatureComponent>,
    /// RFC 9421 `alg` parameter (a structured string when present).
    pub alg: Option<String>,
    /// RFC 9421 `created` parameter (an integer when present; callers apply
    /// their own non-negativity policy).
    pub created: Option<i64>,
    /// RFC 9421 `expires` parameter.
    pub expires: Option<i64>,
    /// RFC 9421 `keyid` parameter.
    pub keyid: Option<String>,
    /// Canonical inner list and parameters for the `@signature-params` line.
    pub params_text: String,
}

/// One parsed `Signature` dictionary member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureMember {
    /// Signature label (dictionary key).
    pub label: String,
    /// Decoded byte-sequence value.
    pub signature: Vec<u8>,
    /// Whether the byte sequence carried `;` parameters. Callers decide
    /// whether to accept or reject these.
    pub has_parameters: bool,
}

/// One parsed `Content-Digest` dictionary member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentDigestMember {
    /// Digest algorithm name as sent (for example `sha-256`).
    pub algorithm: String,
    /// Decoded byte-sequence value.
    pub digest: Vec<u8>,
    /// Whether the byte sequence carried `;` parameters. Callers decide
    /// whether to accept or reject these.
    pub has_parameters: bool,
}

/// Parse a field as an RFC 8941 dictionary. Byte-sequence failures map to
/// [`SyntaxErrorKind::Encoding`] so callers can distinguish undecodable
/// values from malformed shapes; everything else is
/// [`SyntaxErrorKind::Malformed`].
fn parse_dictionary(input: &str, field: &str) -> Result<Dictionary, SyntaxError> {
    Parser::new(input)
        .with_version(Version::Rfc8941)
        .parse::<Dictionary>()
        .map_err(|error| {
            let message = format!("invalid {field} field: {error}");
            if error.to_string().contains("invalid byte sequence") {
                SyntaxError::encoding(message)
            } else {
                SyntaxError::malformed(message)
            }
        })
}

fn take_integer(params: &sfv::Parameters, key: &str) -> Result<Option<i64>, SyntaxError> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    match value {
        BareItem::Integer(value) => Ok(Some(i64::from(*value))),
        _ => Err(SyntaxError::malformed(format!(
            "malformed Signature-Input {key} parameter"
        ))),
    }
}

fn take_string(params: &sfv::Parameters, key: &str) -> Result<Option<String>, SyntaxError> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    match value {
        BareItem::String(value) => Ok(Some(value.as_str().to_owned())),
        _ => Err(SyntaxError::malformed(format!(
            "malformed Signature-Input {key} parameter"
        ))),
    }
}

/// Canonical `(...)` plus parameters for one dictionary member, serialized
/// from the parsed SF model.
fn canonical_params_text(label: &sfv::Key, entry: &ListEntry) -> Result<String, SyntaxError> {
    let mut single = Dictionary::new();
    single.insert(label.clone(), entry.clone());
    let serialized = single.serialize().ok_or_else(|| {
        SyntaxError::malformed(format!(
            "invalid Signature-Input label '{}'",
            label.as_str()
        ))
    })?;
    let prefix = format!("{}=", label.as_str());
    serialized
        .strip_prefix(&prefix)
        .map(str::to_owned)
        .ok_or_else(|| {
            SyntaxError::malformed(format!(
                "invalid Signature-Input label '{}'",
                label.as_str()
            ))
        })
}

/// Parse a `Signature-Input` field into its dictionary members.
///
/// Every member value must be an inner list of quoted component identifiers;
/// `created`/`expires` must be integers and `alg`/`keyid` must be strings.
/// Unknown parameters are returned only through their effect on
/// [`SignatureInputEntry::params_text`]; callers ignore them.
pub fn parse_signature_input(input: &str) -> Result<Vec<SignatureInputEntry>, SyntaxError> {
    let members = parse_dictionary(input, "Signature-Input")?;
    let mut entries = Vec::with_capacity(members.len());
    for (label, entry) in &members {
        let label_text = label.as_str().to_owned();
        let ListEntry::InnerList(inner) = entry else {
            return Err(SyntaxError::malformed(format!(
                "Signature-Input label '{label_text}' must be followed by covered components"
            )));
        };
        let mut components = Vec::with_capacity(inner.items.len());
        for item in &inner.items {
            let BareItem::String(name) = &item.bare_item else {
                return Err(SyntaxError::malformed(format!(
                    "invalid Signature-Input component in '{label_text}'"
                )));
            };
            components.push(SignatureComponent {
                name: name.as_str().to_owned(),
                has_parameters: !item.params.is_empty(),
            });
        }
        let created = take_integer(&inner.params, "created")?;
        let expires = take_integer(&inner.params, "expires")?;
        let alg = take_string(&inner.params, "alg")?;
        let keyid = take_string(&inner.params, "keyid")?;
        let params_text = canonical_params_text(label, entry)?;
        entries.push(SignatureInputEntry {
            label: label_text,
            components,
            alg,
            created,
            expires,
            keyid,
            params_text,
        });
    }
    Ok(entries)
}

/// Parse a `Signature` field into its dictionary members.
///
/// Every member value must be a byte sequence. Parameters on a member are
/// validated and reported through [`SignatureMember::has_parameters`] for
/// the caller to accept or reject.
pub fn parse_signature(input: &str) -> Result<Vec<SignatureMember>, SyntaxError> {
    let members = parse_dictionary(input, "Signature")?;
    let mut out = Vec::with_capacity(members.len());
    for (label, entry) in &members {
        let label_text = label.as_str().to_owned();
        let ListEntry::Item(item) = entry else {
            return Err(SyntaxError::malformed(format!(
                "invalid Signature label '{label_text}' member"
            )));
        };
        let BareItem::ByteSequence(raw) = &item.bare_item else {
            return Err(SyntaxError::malformed(format!(
                "invalid Signature label '{label_text}' member"
            )));
        };
        out.push(SignatureMember {
            label: label_text,
            signature: raw.clone(),
            has_parameters: !item.params.is_empty(),
        });
    }
    Ok(out)
}

/// Parse a `Content-Digest` field into its dictionary members.
///
/// Every member value must be a byte sequence. Parameters on a member are
/// validated and reported through [`ContentDigestMember::has_parameters`]
/// for the caller to accept or reject.
pub fn parse_content_digest(input: &str) -> Result<Vec<ContentDigestMember>, SyntaxError> {
    let members = parse_dictionary(input, "Content-Digest")?;
    let mut out = Vec::with_capacity(members.len());
    for (label, entry) in &members {
        let label_text = label.as_str().to_owned();
        let ListEntry::Item(item) = entry else {
            return Err(SyntaxError::malformed(format!(
                "invalid content-digest {label_text} member"
            )));
        };
        let BareItem::ByteSequence(raw) = &item.bare_item else {
            return Err(SyntaxError::malformed(format!(
                "invalid content-digest {label_text} member"
            )));
        };
        out.push(ContentDigestMember {
            algorithm: label_text,
            digest: raw.clone(),
            has_parameters: !item.params.is_empty(),
        });
    }
    Ok(out)
}

#[cfg(test)]
#[path = "signature_syntax/tests.rs"]
mod tests;
