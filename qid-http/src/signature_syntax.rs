//! Strict RFC 9421 / RFC 8941 wire syntax for HTTP message signatures.
//!
//! Single owner for the `Signature-Input`, `Signature` and `Content-Digest`
//! structured-field syntax shared by the OAuth signed-ingress profile and
//! the AAuth signed-agent profile. This module parses syntax only:
//! dictionaries, inner lists, bare items and parameters, honouring quoting and nesting instead of
//! delimiter splitting. Profile policy stays with the callers: each profile
//! keeps its own algorithm identifiers, covered-component requirements, key
//! trust, freshness rules and rejection mapping, so the profiles never
//! accept the same requests through this module.
//!
//! Strictness notes:
//!
//! - Member splitting honours quoted strings, byte sequences (`:...:`) and
//!   inner-list parentheses, so a quoted `;` or `,` never splits the field.
//! - `Signature` and `Content-Digest` values must be byte sequences with
//!   standard base64; bare tokens are not signatures.
//! - `Signature-Input` `created`/`expires` must be integers and `alg`/`keyid`
//!   must be strings; quoted integers and bare algorithms are malformed.
//! - Duplicate dictionary keys and duplicate parameter keys fail closed.

use base64::Engine as _;
use std::collections::BTreeSet;

/// How shared-syntax parsing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// The field is not well-formed structured syntax.
    Malformed,
    /// A dictionary key or parameter key appears twice.
    Duplicate,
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

    fn duplicate(message: impl Into<String>) -> Self {
        Self {
            kind: SyntaxErrorKind::Duplicate,
            message: message.into(),
        }
    }

    fn encoding(message: impl Into<String>) -> Self {
        Self {
            kind: SyntaxErrorKind::Encoding,
            message: message.into(),
        }
    }

    /// What failed: structural, duplicate or encoding.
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

/// RFC 8941 bare item. Decimal text is normalized without floating-point rounding.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Token(String),
    Text(String),
    Bytes(String),
    Integer(i64),
    Decimal(String),
    Boolean(bool),
}

/// One `;key[=value]` parameter. A missing value is boolean true.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Param {
    key: String,
    value: Item,
}

/// One inner-list item with its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListItem {
    value: Item,
    params: Vec<Param>,
}

/// One dictionary member with its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    key: String,
    value: Option<MemberValue>,
    params: Vec<Param>,
}

/// A dictionary member value: an item or an inner list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MemberValue {
    Item(Item),
    List(Vec<ListItem>),
}

/// Cursor parser over the field value bytes.
struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn malformed(&self, what: impl Into<String>) -> SyntaxError {
        SyntaxError::malformed(what.into())
    }

    /// Skip optional whitespace around structural delimiters.
    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// Skip spaces inside an inner list; returns how many were skipped so
    /// callers can require a separator between items.
    fn skip_spaces(&mut self) -> usize {
        let start = self.pos;
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
        self.pos - start
    }

    /// A dictionary or parameter key: lowercase structured token.
    fn parse_key(&mut self) -> Result<String, SyntaxError> {
        let start = self.pos;
        match self.peek() {
            Some(b'a'..=b'z' | b'*') => self.pos += 1,
            _ => return Err(self.malformed("expected dictionary or parameter key")),
        }
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*')
        ) {
            self.pos += 1;
        }
        // Positions only advance over ASCII bytes, so slicing is safe.
        Ok(self.input[start..self.pos].to_owned())
    }

    /// A bare structured token value.
    fn parse_token(&mut self) -> Result<String, SyntaxError> {
        let start = self.pos;
        match self.peek() {
            Some(b'A'..=b'Z' | b'a'..=b'z' | b'*') => self.pos += 1,
            _ => return Err(self.malformed("expected token")),
        }
        while matches!(
            self.peek(),
            Some(
                b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
                | b':'
                | b'/',
            )
        ) {
            self.pos += 1;
        }
        Ok(self.input[start..self.pos].to_owned())
    }

    /// A quoted string with only `\"` and `\\` escapes.
    fn parse_string(&mut self) -> Result<String, SyntaxError> {
        // The caller peeked the opening quote.
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.malformed("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => out.push(b'"'),
                        Some(b'\\') => out.push(b'\\'),
                        _ => return Err(self.malformed("invalid string escape")),
                    }
                    self.pos += 1;
                }
                Some(byte) if is_string_char(byte) => {
                    out.push(byte);
                    self.pos += 1;
                }
                Some(_) => return Err(self.malformed("invalid character in string")),
            }
        }
        // Every pushed byte is ASCII by construction.
        String::from_utf8(out).map_err(|_| self.malformed("invalid string"))
    }

    /// A byte sequence; returns the raw text between the colons so callers
    /// decode it with their own diagnostics.
    fn parse_byte_sequence(&mut self) -> Result<String, SyntaxError> {
        // The caller peeked the opening colon.
        self.pos += 1;
        let start = self.pos;
        loop {
            match self.peek() {
                None => return Err(self.malformed("unterminated byte sequence")),
                Some(b':') => {
                    let raw = self
                        .input
                        .get(start..self.pos)
                        .ok_or_else(|| self.malformed("invalid byte sequence"))?
                        .to_owned();
                    self.pos += 1;
                    return Ok(raw);
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    fn digits(&mut self) -> &'a str {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        &self.input[start..self.pos]
    }

    fn parse_number(&mut self) -> Result<Item, SyntaxError> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let whole = self.digits();
        if whole.is_empty() || whole.len() > 15 {
            return Err(self.malformed("invalid number"));
        }
        if self.peek() != Some(b'.') {
            return self.input[start..self.pos]
                .parse()
                .map(Item::Integer)
                .map_err(|_| self.malformed("invalid integer"));
        }
        self.pos += 1;
        let fraction = self.digits();
        if whole.len() > 12 || !(1..=3).contains(&fraction.len()) {
            return Err(self.malformed("invalid decimal"));
        }
        let whole = whole.trim_start_matches('0');
        let fraction = fraction.trim_end_matches('0');
        let sign = if negative && !(whole.is_empty() && fraction.is_empty()) {
            "-"
        } else {
            ""
        };
        let whole = if whole.is_empty() { "0" } else { whole };
        let fraction = if fraction.is_empty() { "0" } else { fraction };
        Ok(Item::Decimal(format!("{sign}{whole}.{fraction}")))
    }

    /// One structured item.
    fn parse_item(&mut self) -> Result<Item, SyntaxError> {
        match self.peek() {
            Some(b'"') => Ok(Item::Text(self.parse_string()?)),
            Some(b':') => Ok(Item::Bytes(self.parse_byte_sequence()?)),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b'?') => {
                self.pos += 1;
                let Some(bit @ (b'0' | b'1')) = self.peek() else {
                    return Err(self.malformed("invalid boolean"));
                };
                self.pos += 1;
                Ok(Item::Boolean(bit == b'1'))
            }
            Some(b'A'..=b'Z' | b'a'..=b'z' | b'*') => Ok(Item::Token(self.parse_token()?)),
            _ => Err(self.malformed("expected item")),
        }
    }

    /// `;key[=value]` parameters following an item, inner list or key.
    fn parse_params(&mut self) -> Result<Vec<Param>, SyntaxError> {
        let mut params = Vec::new();
        while self.peek() == Some(b';') {
            self.pos += 1;
            self.skip_spaces();
            let key = self.parse_key()?;
            let value = if self.peek() == Some(b'=') {
                self.pos += 1;
                match self.parse_item()? {
                    Item::Bytes(raw) => {
                        use base64::engine::general_purpose::STANDARD;
                        let bytes = decode_byte_sequence(&raw).map_err(|_| {
                            SyntaxError::encoding("invalid byte sequence parameter")
                        })?;
                        Item::Bytes(STANDARD.encode(bytes))
                    }
                    item => item,
                }
            } else {
                Item::Boolean(true)
            };
            params.push(Param { key, value });
        }
        Ok(params)
    }

    fn parse_inner_list(&mut self) -> Result<Vec<ListItem>, SyntaxError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_spaces();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            if self.peek().is_none() {
                return Err(self.malformed("unterminated inner list"));
            }
            let value = self.parse_item()?;
            let params = self.parse_params()?;
            items.push(ListItem { value, params });
            let spaces = self.skip_spaces();
            match self.peek() {
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                Some(_) if spaces > 0 => {}
                _ => return Err(self.malformed("expected space or ')' in inner list")),
            }
        }
        Ok(items)
    }

    /// A dictionary: `key[=value][;params]` members joined by top-level `,`.
    /// Quoted strings, byte sequences and inner lists are consumed whole, so
    /// delimiters inside them never split the field.
    fn parse_dictionary(&mut self) -> Result<Vec<Member>, SyntaxError> {
        let mut members = Vec::new();
        self.skip_ows();
        if self.peek().is_none() {
            return Err(self.malformed("empty field value"));
        }
        loop {
            let key = self.parse_key()?;
            let value = if self.peek() == Some(b'=') {
                self.pos += 1;
                Some(if self.peek() == Some(b'(') {
                    MemberValue::List(self.parse_inner_list()?)
                } else {
                    MemberValue::Item(self.parse_item()?)
                })
            } else {
                None
            };
            let params = self.parse_params()?;
            members.push(Member { key, value, params });
            self.skip_ows();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ows();
                    if self.peek().is_none() {
                        return Err(self.malformed("trailing comma in field value"));
                    }
                }
                None => break,
                Some(_) => return Err(self.malformed("expected ',' between members")),
            }
        }
        Ok(members)
    }
}

/// Visible ASCII bytes allowed inside a structured string.
fn is_string_char(byte: u8) -> bool {
    matches!(byte, 0x20 | 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

fn parse_dictionary_field(input: &str) -> Result<Vec<Member>, SyntaxError> {
    Parser::new(input).parse_dictionary()
}

/// RFC 8941 byte sequences use standard base64; parsers synthesize omitted
/// padding, while serializers below always emit it.
fn decode_byte_sequence(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    STANDARD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
}

/// RFC 8941 §4.1 serialization. Strings contain only printable ASCII, so
/// only backslash and double quote need escaping.
fn render_item(item: &Item) -> String {
    match item {
        Item::Token(text) | Item::Decimal(text) => text.clone(),
        Item::Text(text) => format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")),
        Item::Bytes(raw) => format!(":{raw}:"),
        Item::Integer(value) => value.to_string(),
        Item::Boolean(value) => format!("?{}", u8::from(*value)),
    }
}

fn append_params(out: &mut String, params: &[Param]) {
    for param in params {
        out.push(';');
        out.push_str(&param.key);
        if param.value != Item::Boolean(true) {
            out.push('=');
            out.push_str(&render_item(&param.value));
        }
    }
}

/// Reject duplicate parameter keys with a field-specific diagnostic.
fn check_param_dupes(params: &[Param], owner: &str) -> Result<(), SyntaxError> {
    let mut seen = BTreeSet::new();
    for param in params {
        if !seen.insert(param.key.as_str()) {
            return Err(SyntaxError::duplicate(format!(
                "duplicate parameter '{}' in {owner}",
                param.key
            )));
        }
    }
    Ok(())
}

fn take_integer(params: &[Param], key: &str) -> Result<Option<i64>, SyntaxError> {
    let Some(param) = params.iter().find(|item| item.key == key) else {
        return Ok(None);
    };
    match &param.value {
        Item::Integer(value) => Ok(Some(*value)),
        item => Err(SyntaxError::malformed(format!(
            "malformed Signature-Input {key} parameter '{}'",
            render_item(item)
        ))),
    }
}

fn take_string(params: &[Param], key: &str) -> Result<Option<String>, SyntaxError> {
    let Some(param) = params.iter().find(|item| item.key == key) else {
        return Ok(None);
    };
    match &param.value {
        Item::Text(value) => Ok(Some(value.clone())),
        item => Err(SyntaxError::malformed(format!(
            "malformed Signature-Input {key} parameter '{}'",
            render_item(item)
        ))),
    }
}

/// Parse a `Signature-Input` field into its dictionary members.
///
/// Every member value must be an inner list of quoted component identifiers;
/// `created`/`expires` must be integers and `alg`/`keyid` must be strings.
/// Unknown parameters are returned only through their effect on
/// [`SignatureInputEntry::params_text`]; callers ignore them.
pub fn parse_signature_input(input: &str) -> Result<Vec<SignatureInputEntry>, SyntaxError> {
    let members = parse_dictionary_field(input).map_err(|error| SyntaxError {
        kind: error.kind,
        message: format!("invalid Signature-Input field: {}", error.message),
    })?;
    let mut entries = Vec::with_capacity(members.len());
    let mut seen = BTreeSet::new();
    for member in &members {
        if !seen.insert(member.key.as_str()) {
            return Err(SyntaxError::duplicate(format!(
                "duplicate Signature-Input label '{}'",
                member.key
            )));
        }
        let Some(MemberValue::List(items)) = &member.value else {
            return Err(SyntaxError::malformed(format!(
                "Signature-Input label '{}' must be followed by covered components",
                member.key
            )));
        };
        let mut components = Vec::with_capacity(items.len());
        let mut params_text = String::from("(");
        for item in items {
            let Item::Text(name) = &item.value else {
                return Err(SyntaxError::malformed(format!(
                    "invalid Signature-Input component in '{}'",
                    member.key
                )));
            };
            let mut seen_item = BTreeSet::new();
            for param in &item.params {
                if !seen_item.insert(param.key.as_str()) {
                    return Err(SyntaxError::duplicate(format!(
                        "duplicate Signature-Input component parameter '{}'",
                        param.key
                    )));
                }
            }
            if !components.is_empty() {
                params_text.push(' ');
            }
            params_text.push_str(&render_item(&item.value));
            append_params(&mut params_text, &item.params);
            components.push(SignatureComponent {
                name: name.clone(),
                has_parameters: !item.params.is_empty(),
            });
        }
        let mut seen = BTreeSet::new();
        for param in &member.params {
            if !seen.insert(param.key.as_str()) {
                return Err(SyntaxError::duplicate(format!(
                    "duplicate Signature-Input parameter '{}'",
                    param.key
                )));
            }
        }
        let created = take_integer(&member.params, "created")?;
        let expires = take_integer(&member.params, "expires")?;
        let alg = take_string(&member.params, "alg")?;
        let keyid = take_string(&member.params, "keyid")?;
        params_text.push(')');
        append_params(&mut params_text, &member.params);
        entries.push(SignatureInputEntry {
            label: member.key.clone(),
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
/// Every member value must be a byte sequence with standard base64.
/// Parameters on a member are validated and reported through
/// [`SignatureMember::has_parameters`] for the caller to accept or reject.
pub fn parse_signature(input: &str) -> Result<Vec<SignatureMember>, SyntaxError> {
    let members = parse_dictionary_field(input).map_err(|error| SyntaxError {
        kind: error.kind,
        message: format!("invalid Signature field: {}", error.message),
    })?;
    let mut out = Vec::with_capacity(members.len());
    let mut seen = BTreeSet::new();
    for member in &members {
        let Some(MemberValue::Item(Item::Bytes(raw))) = &member.value else {
            return Err(SyntaxError::malformed(format!(
                "invalid Signature label '{}' member",
                member.key
            )));
        };
        if !seen.insert(member.key.as_str()) {
            return Err(SyntaxError::duplicate(format!(
                "duplicate Signature label '{}'",
                member.key
            )));
        }
        check_param_dupes(
            &member.params,
            &format!("Signature member '{}'", member.key),
        )?;
        let signature = decode_byte_sequence(raw).map_err(|error| {
            SyntaxError::encoding(format!("invalid Signature byte sequence encoding: {error}"))
        })?;
        out.push(SignatureMember {
            label: member.key.clone(),
            signature,
            has_parameters: !member.params.is_empty(),
        });
    }
    Ok(out)
}

/// Parse a `Content-Digest` field into its dictionary members.
///
/// Every member value must be a byte sequence with standard base64.
/// Parameters on a member are validated and reported through
/// [`ContentDigestMember::has_parameters`] for the caller to accept or
/// reject.
pub fn parse_content_digest(input: &str) -> Result<Vec<ContentDigestMember>, SyntaxError> {
    let members = parse_dictionary_field(input).map_err(|error| SyntaxError {
        kind: error.kind,
        message: format!("invalid Content-Digest field: {}", error.message),
    })?;
    let mut out = Vec::with_capacity(members.len());
    let mut seen = BTreeSet::new();
    for member in &members {
        let Some(MemberValue::Item(Item::Bytes(raw))) = &member.value else {
            return Err(SyntaxError::malformed(format!(
                "invalid content-digest {} member",
                member.key
            )));
        };
        if !seen.insert(member.key.as_str()) {
            return Err(SyntaxError::duplicate(format!(
                "duplicate content-digest {} member",
                member.key
            )));
        }
        check_param_dupes(
            &member.params,
            &format!("content-digest member '{}'", member.key),
        )?;
        let digest = decode_byte_sequence(raw).map_err(|error| {
            SyntaxError::encoding(format!(
                "invalid content-digest {} encoding: {error}",
                member.key
            ))
        })?;
        out.push(ContentDigestMember {
            algorithm: member.key.clone(),
            digest,
            has_parameters: !member.params.is_empty(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parses_single_signature_input_with_ordered_parameters() {
        let entries = parse_signature_input(
            "sig1=(\"@method\" \"@authority\" \"@path\");keyid=\"signer\";alg=\"hmac-sha256\";created=1700000000",
        )
        .unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.label, "sig1");
        assert_eq!(
            entry
                .components
                .iter()
                .map(|component| component.name.as_str())
                .collect::<Vec<_>>(),
            vec!["@method", "@authority", "@path"]
        );
        assert_eq!(entry.alg.as_deref(), Some("hmac-sha256"));
        assert_eq!(entry.created, Some(1_700_000_000));
        assert_eq!(entry.expires, None);
        assert_eq!(entry.keyid.as_deref(), Some("signer"));
        assert_eq!(
            entry.params_text,
            "(\"@method\" \"@authority\" \"@path\");keyid=\"signer\";alg=\"hmac-sha256\";created=1700000000"
        );
    }

    #[test]
    fn signature_input_serializes_ordered_components_and_extension_parameters() {
        let entries = parse_signature_input(
            r#"sig1=(  "@method";  flag=?1   "@path" ); keyid="a;\",\\b";created=001;z=?0;a=-00.120;b=?1 , sig2=();n=-0.000;data=:aGk:"#,
        ).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].keyid.as_deref(), Some(r#"a;",\b"#));
        assert_eq!(
            entries[0].params_text,
            r#"("@method";flag "@path");keyid="a;\",\\b";created=1;z=?0;a=-0.12;b"#
        );
        assert_eq!(entries[1].label, "sig2");
        assert_eq!(entries[1].params_text, "();n=0.0;data=:aGk=:");
    }

    #[test]
    fn signature_input_rejects_malformed_and_duplicate_fields() {
        // Each case is one shared-syntax failure the old
        // delimiter-splitting parsers mishandled or described loosely.
        let cases = [
            "sig =()",
            "sig= ()",
            "sig=();x =1",
            "sig=();x=\t1",
            "sig=();\tx",
            "sig=();x=?2",
            "sig=();x=1.",
            "sig=();x=1.1234",
            "sig=();x=1234567890123.0",
            "sig=();created=1.0",
            "sig=();x=:!!!:",
            "",
            "sig1=(\"@method\";created=1",
            "sig1=(\"@method\";created=1,",
            "sig1=(\"@method)",
            "sig1=(\"@method\";created=yesterday",
            "sig1=(\"@method\";created=1;created=2)",
            "sig1=(\"@method\";unknown=1;unknown=2)",
            "sig1=(\"@method\");created=1, sig1=(\"@path\");created=1",
            "sig1=@method;created=1",
            "sig1=(\"@method\" @path);created=1",
            "sig1=(\"@method\");alg=hmac-sha256",
            "sig1=:aGk=:;created=1",
            "sig1",
        ];
        for case in cases {
            assert!(
                parse_signature_input(case).is_err(),
                "must fail closed: {case}"
            );
        }
        // A parameter inside the inner list attaches to the component item:
        // syntactically valid, but flagged so profiles reject covered
        // components carrying parameters.
        let entries = parse_signature_input("sig1=(\"@method\";created=yesterday)").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].components.len(), 1);
        assert!(entries[0].components[0].has_parameters);
        assert!(entries[0].created.is_none());
        let duplicate =
            parse_signature_input("sig1=(\"@method\");created=1, sig1=(\"@path\");created=1")
                .expect_err("duplicate label must fail closed");
        assert_eq!(duplicate.kind(), SyntaxErrorKind::Duplicate);
        let quoted_time = parse_signature_input("sig1=(\"@method\");created=\"1\"")
            .expect_err("quoted integer must fail closed");
        assert_eq!(quoted_time.kind(), SyntaxErrorKind::Malformed);
        assert!(quoted_time.to_string().contains("created"));
    }

    #[test]
    fn signature_requires_structured_byte_sequences() {
        let members = parse_signature("sig1=:aGk=:").unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].label, "sig1");
        assert_eq!(members[0].signature, b"hi");
        assert!(!members[0].has_parameters);
        // RFC 8941 parsers synthesize omitted base64 padding.
        assert_eq!(parse_signature("sig1=:aGk:").unwrap()[0].signature, b"hi");

        // Bare tokens, quoted strings and inner lists are not signatures,
        // and only standard base64 decodes.
        for case in [
            "sig1=abc",
            "sig1=\"abc\"",
            "sig1=(\"@method\")",
            "sig1",
            "sig1=:aGk=:,sig1",
            "sig1=:aGk=:, sig1=:aGk=:",
            "sig1=:!!!:",
            "sig1=:ab-_:", // URL-safe alphabet is not standard base64
        ] {
            assert!(parse_signature(case).is_err(), "must fail closed: {case}");
        }
        let encoding = parse_signature("sig1=:!!!:").expect_err("bad base64 must fail closed");
        assert_eq!(encoding.kind(), SyntaxErrorKind::Encoding);
        let duplicate = parse_signature("sig1=:aGk=:,sig1=:aGk=:")
            .expect_err("duplicate label must fail closed");
        assert_eq!(duplicate.kind(), SyntaxErrorKind::Duplicate);
    }

    #[test]
    fn signature_accepts_parameters_but_reports_them() {
        let members = parse_signature("sig1=:aGk=:;tag=\"one\"").unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].signature, b"hi");
        assert!(members[0].has_parameters);
        assert!(parse_signature("sig1=:aGk=:;tag=\"one\";tag=\"two\"").is_err());
    }

    #[test]
    fn content_digest_parses_dictionary_with_decoded_members() {
        let members = parse_content_digest("sha-256=:aGk=:, sha-512=:aGk=:;a=1").unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].algorithm, "sha-256");
        assert_eq!(members[0].digest, b"hi");
        assert!(!members[0].has_parameters);
        assert_eq!(members[1].algorithm, "sha-512");
        assert!(members[1].has_parameters);
        assert_eq!(
            parse_content_digest("sha-256=:aGk:").unwrap()[0].digest,
            b"hi"
        );

        for case in [
            "sha-256",
            "sha-256,sha-256=:aGk=:",
            "sha-256=:aGk=:,sha-256=:aGk=:",
            "sha-256=abc",
            "sha-256=:!!!:",
            "sha-256=:aGk=:,",
        ] {
            assert!(
                parse_content_digest(case).is_err(),
                "must fail closed: {case}"
            );
        }
        let encoding =
            parse_content_digest("sha-256=:!!!:").expect_err("bad base64 must fail closed");
        assert_eq!(encoding.kind(), SyntaxErrorKind::Encoding);
    }
}
