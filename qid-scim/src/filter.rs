//! SCIM 2.0 filter parsing and helpers.

use crate::inbound::custom::{Schemas, filter_attribute, valid_scalar};
use crate::inbound::{
    CORE_GROUP_SCHEMA, CORE_USER_SCHEMA, enterprise_attribute, qualified_attribute,
};
use caseless::Caseless;
use qid_core::{
    config::{CustomScimAttributeConfig, CustomScimSchemaConfig},
    error::{QidError, QidResult},
};
use qid_storage::{
    ScimCustomFilter, ScimCustomFilterKind, ScimCustomFilterValue, ScimCustomSubstringFilter,
    ScimEnterpriseAttribute, ScimGroupAttribute, ScimGroupFilter, ScimListFilter,
    ScimNumericComparison, ScimNumericFilter, ScimSubstring, ScimUserAttribute, ScimUserFilter,
};

#[derive(Debug)]
pub struct EqFilter<'a> {
    pub attribute: &'a str,
    pub value: EqFilterValue,
}

#[derive(Debug)]
pub enum EqFilterValue {
    String(String),
    Bool(bool),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Comparison {
    Eq,
    Ne,
    Substring(ScimSubstring),
    Range(ScimNumericComparison),
}

impl Comparison {
    const ALL: [Self; 9] = [
        Self::Eq,
        Self::Ne,
        Self::Substring(ScimSubstring::Contains),
        Self::Substring(ScimSubstring::StartsWith),
        Self::Substring(ScimSubstring::EndsWith),
        Self::Range(ScimNumericComparison::Gt),
        Self::Range(ScimNumericComparison::Ge),
        Self::Range(ScimNumericComparison::Lt),
        Self::Range(ScimNumericComparison::Le),
    ];

    fn token(self) -> &'static str {
        match self {
            Self::Eq => " eq ",
            Self::Ne => " ne ",
            Self::Substring(ScimSubstring::Contains) => " co ",
            Self::Substring(ScimSubstring::StartsWith) => " sw ",
            Self::Substring(ScimSubstring::EndsWith) => " ew ",
            Self::Range(ScimNumericComparison::Gt) => " gt ",
            Self::Range(ScimNumericComparison::Ge) => " ge ",
            Self::Range(ScimNumericComparison::Lt) => " lt ",
            Self::Range(ScimNumericComparison::Le) => " le ",
        }
    }

    fn unsupported(self) -> QidError {
        QidError::BadRequest {
            message: format!("unsupported SCIM filter operator: {}", self.token().trim()),
        }
    }
}

const MAX_FILTER_LENGTH: usize = 2048;

pub fn parse_eq_filter<'a>(
    filter: &'a str,
    allowed_attributes: &[&str],
) -> QidResult<EqFilter<'a>> {
    let (attribute, value) = parse_eq_filter_with(filter, |attribute| {
        allowed_attributes
            .iter()
            .any(|allowed| attribute.eq_ignore_ascii_case(allowed))
            .then_some(attribute)
    })?;
    Ok(EqFilter { attribute, value })
}

/// PATCH supports one typed equality selector on a known multi-valued attribute.
pub(crate) struct ValuePath<'a> {
    selector: EqFilter<'a>,
    pub(crate) subattribute: Option<(&'a str, &'a str)>,
}

impl ValuePath<'_> {
    pub(crate) fn selector_attribute(&self) -> &str {
        self.selector.attribute
    }

    pub(crate) fn matches(&self, item: &serde_json::Value) -> bool {
        let Some(value) = item.get(self.selector.attribute) else {
            return false;
        };
        match &self.selector.value {
            EqFilterValue::String(_) => value
                .as_str()
                .is_some_and(|actual| self.matches_string(actual)),
            EqFilterValue::Bool(expected) => value.as_bool() == Some(*expected),
        }
    }

    pub(crate) fn matches_string(&self, actual: &str) -> bool {
        let EqFilterValue::String(expected) = &self.selector.value else {
            return false;
        };
        if actual.is_ascii() && expected.is_ascii() {
            actual.eq_ignore_ascii_case(expected)
        } else {
            actual.chars().canonical_caseless_match(expected.chars())
        }
    }
}

pub(crate) fn parse_value_path<'a>(
    path: &str,
    attribute: &str,
    fields: &'a [(&str, &str)],
) -> QidResult<ValuePath<'a>> {
    let invalid = || QidError::BadRequest {
        message: "unsupported SCIM PATCH value path".into(),
    };
    let (_, tail) = path
        .split_once('[')
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case(attribute))
        .ok_or_else(invalid)?;
    // A quoted selector value can itself contain closing brackets. The last
    // bracket must terminate the selector; the filter parser checks its content.
    let (filter, suffix) = tail.rsplit_once(']').ok_or_else(invalid)?;
    let field = |name: &str| {
        fields
            .iter()
            .copied()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    let subattribute = match suffix {
        "" => None,
        _ => Some(
            suffix
                .strip_prefix('.')
                .and_then(field)
                .ok_or_else(invalid)?,
        ),
    };
    let ((attribute, ty), value) = parse_eq_filter_with(filter, field)?;
    if !matches!(
        (ty, &value),
        ("string", EqFilterValue::String(_)) | ("boolean", EqFilterValue::Bool(_))
    ) {
        return Err(invalid());
    }
    Ok(ValuePath {
        selector: EqFilter { attribute, value },
        subattribute,
    })
}

pub(crate) fn parse_eq_filter_with<'a, A>(
    filter: &'a str,
    field: impl FnOnce(&'a str) -> Option<A>,
) -> QidResult<(A, EqFilterValue)> {
    let (field, literal) = split_eq_filter(filter, field)?;
    Ok((field, parse_eq_filter_value(literal)?))
}

fn check_filter_length(filter: &str) -> QidResult<()> {
    if filter.len() > MAX_FILTER_LENGTH {
        return Err(QidError::BadRequest {
            message: format!("SCIM filter exceeds maximum length of {MAX_FILTER_LENGTH}"),
        });
    }
    Ok(())
}

fn unsupported_attribute(attribute: &str) -> QidError {
    QidError::BadRequest {
        message: format!("unsupported SCIM filter attribute {attribute}"),
    }
}

// Only list filters call this. Equality-only callers (including PATCH
// selectors) still reject the operator.
fn parse_presence<A>(filter: &str, field: impl FnOnce(&str) -> Option<A>) -> QidResult<Option<A>> {
    let mut tokens = filter.trim().split_ascii_whitespace();
    let (Some(attribute), Some(operator)) = (tokens.next(), tokens.next()) else {
        return Ok(None);
    };
    if !operator.eq_ignore_ascii_case("pr") || tokens.next().is_some() {
        return Ok(None);
    }
    field(attribute)
        .map(Some)
        .ok_or_else(|| unsupported_attribute(attribute))
}

fn split_eq_filter<'a, A>(
    filter: &'a str,
    field: impl FnOnce(&'a str) -> Option<A>,
) -> QidResult<(A, &'a str)> {
    let (field, comparison, value) = split_comparison_filter(filter, field)?;
    if comparison != Comparison::Eq {
        return Err(comparison.unsupported());
    }
    Ok((field, value))
}

fn split_comparison_filter<'a, A>(
    filter: &'a str,
    field: impl FnOnce(&'a str) -> Option<A>,
) -> QidResult<(A, Comparison, &'a str)> {
    check_filter_length(filter)?;
    let filter = filter.trim();
    let unquoted = without_quoted_values(filter);
    for op in &[" and ", " or ", " pr"] {
        if find_ascii_case_insensitive(&unquoted, op).is_some() {
            return Err(QidError::BadRequest {
                message: format!("unsupported SCIM filter operator: {op}"),
            });
        }
    }
    let mut operators = Comparison::ALL.into_iter().filter_map(|op| {
        let token = op.token();
        find_ascii_case_insensitive(&unquoted, token).map(|index| (index, token.len(), op))
    });
    let unsupported = || QidError::BadRequest {
        message: "unsupported SCIM filter".into(),
    };
    let (index, len, comparison) = operators.next().ok_or_else(unsupported)?;
    if operators.next().is_some() {
        return Err(unsupported());
    }
    let attribute = filter[..index].trim();
    let value = filter[index + len..].trim();
    let field = field(attribute).ok_or_else(|| unsupported_attribute(attribute))?;
    Ok((field, comparison, value))
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Mask quoted values without changing byte offsets or introducing spaces
/// that could be mistaken for operator delimiters.
fn without_quoted_values(filter: &str) -> String {
    let mut out = String::with_capacity(filter.len());
    let mut quoted = false;
    let mut escaped = false;
    for ch in filter.chars() {
        if quoted || ch == '"' {
            out.extend(std::iter::repeat_n('\0', ch.len_utf8()));
        } else {
            out.push(ch);
        }
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        }
    }
    out
}

/// Parse the value of an equality filter.
///
/// A quoted value is unquoted and its JSON escapes are decoded, so a value
/// that carries a quote matches the stored value. The function is public so
/// the fuzz target can feed bytes straight into the decoder.
pub fn parse_eq_filter_value(value: &str) -> QidResult<EqFilterValue> {
    if let Some(value) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(EqFilterValue::String(unescape_filter_value(value)?));
    }
    match value {
        "true" => Ok(EqFilterValue::Bool(true)),
        "false" => Ok(EqFilterValue::Bool(false)),
        _ => Err(QidError::BadRequest {
            message: "SCIM filter value must be a quoted string or boolean".to_string(),
        }),
    }
}

/// The value of a quoted filter value, with its JSON escapes decoded, so a
/// value that carries a quote matches the stored value.
fn unescape_filter_value(value: &str) -> QidResult<String> {
    serde_json::from_str(&format!("\"{value}\"")).map_err(|e| QidError::BadRequest {
        message: format!("SCIM filter value is not a valid quoted string: {e}"),
    })
}

enum UserField<'a> {
    BuiltIn(ScimUserAttribute),
    Custom(
        &'a CustomScimSchemaConfig,
        &'a CustomScimAttributeConfig,
        ScimCustomFilterKind,
    ),
}

fn user_attribute(path: &str) -> Option<ScimUserAttribute> {
    use ScimEnterpriseAttribute::*;
    let attribute = qualified_attribute(path, CORE_USER_SCHEMA).unwrap_or(path);
    Some(if attribute.eq_ignore_ascii_case("userName") {
        ScimUserAttribute::UserName
    } else if attribute.eq_ignore_ascii_case("emails.value") {
        ScimUserAttribute::EmailValue
    } else if attribute.eq_ignore_ascii_case("id") {
        ScimUserAttribute::Id
    } else if attribute.eq_ignore_ascii_case("externalId") {
        ScimUserAttribute::ExternalId
    } else if attribute.eq_ignore_ascii_case("active") {
        ScimUserAttribute::Active
    } else {
        let key = enterprise_attribute(path)?;
        let field = [
            Department,
            EmployeeNumber,
            CostCenter,
            Organization,
            Division,
        ]
        .into_iter()
        .find(|field| field.key().eq_ignore_ascii_case(key))?;
        ScimUserAttribute::Enterprise(field)
    })
}

// Each parenthesized level collects conjunctions before joining them with OR.
// Keep the parse stack on the heap: redundant parentheses can consume almost
// the entire byte budget without contributing anything to the expression tree.
struct ListGroup<T> {
    and: Vec<ScimListFilter<T>>,
    or: Vec<ScimListFilter<T>>,
    negated: bool,
}

impl<T> ListGroup<T> {
    fn new(negated: bool) -> Self {
        Self {
            and: Vec::new(),
            or: Vec::new(),
            negated,
        }
    }

    fn end_conjunction(&mut self, last: ScimListFilter<T>) {
        self.or
            .push(join_filter(std::mem::take(&mut self.and), last, true));
    }

    fn finish(self, last: ScimListFilter<T>) -> ScimListFilter<T> {
        use ScimListFilter::Not;
        let conjunction = join_filter(self.and, last, true);
        let child = join_filter(self.or, conjunction, false);
        match (self.negated, child) {
            (true, Not(inner)) => *inner,
            (true, child) => Not(Box::new(child)),
            (false, child) => child,
        }
    }
}

fn join_filter<T>(
    mut terms: Vec<ScimListFilter<T>>,
    last: ScimListFilter<T>,
    all: bool,
) -> ScimListFilter<T> {
    if terms.is_empty() {
        return last;
    }
    use ScimListFilter::{All, Any, False};
    terms.push(last);
    // The terms are already validated; constant false can now be folded.
    let is_false = |term: &ScimListFilter<T>| matches!(term, False);
    if all {
        if terms.iter().any(is_false) {
            False
        } else {
            All(terms)
        }
    } else {
        terms.retain(|term| !is_false(term));
        if terms.is_empty() { False } else { Any(terms) }
    }
}

// Find only structural tokens, retaining the original byte spans for atoms.
fn filter_controls(mask: &str) -> impl Iterator<Item = (usize, usize, &'static str)> + '_ {
    let mut rest = mask;
    std::iter::from_fn(move || {
        loop {
            rest = rest.trim_ascii_start();
            let start = mask.len() - rest.len();
            let len = match rest.as_bytes().first()? {
                b'(' | b')' => 1,
                _ => rest
                    .find(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '(' | ')'))
                    .unwrap_or(rest.len()),
            };
            let (word, tail) = rest.split_at(len);
            rest = tail;
            if let Some(token) = ["(", ")", "not", "and", "or"]
                .into_iter()
                .find(|token| word.eq_ignore_ascii_case(token))
            {
                return Some((start, start + len, token));
            }
        }
    })
}

/// Root Search permits at most one conjunction, outside quoted literals.
pub(crate) fn root_terms(filter: &str) -> QidResult<(&str, Option<&str>)> {
    check_filter_length(filter)?;
    let mask = without_quoted_values(filter);
    let mut controls = filter_controls(&mask);
    match (controls.next(), controls.next()) {
        (None, None) => Ok((filter, None)),
        (Some((start, end, "and")), None) => Ok((&filter[..start], Some(&filter[end..]))),
        _ => Err(QidError::BadRequest {
            message: "unsupported SCIM root filter expression".into(),
        }),
    }
}

fn parse_list_filter<T>(
    filter: &str,
    parse_atom: impl Fn(&str) -> QidResult<Option<T>>,
) -> QidResult<ScimListFilter<T>> {
    use ScimListFilter::{Atom, False};
    check_filter_length(filter)?;
    let invalid = || QidError::BadRequest {
        message: "malformed SCIM list filter expression".into(),
    };
    let mask = without_quoted_values(filter);
    let mut groups = Vec::new();
    let mut group = ListGroup::new(false);
    let mut current = None;
    let mut negated = false;
    let mut previous = 0;
    let end = filter.len();
    for (start, end, token) in filter_controls(&mask).chain(std::iter::once((end, end, ""))) {
        let atom = filter[previous..start].trim();
        previous = end;
        if !atom.is_empty() {
            if current.is_some() || negated {
                return Err(invalid());
            }
            // Wrong-typed built-in literals are false, not syntax errors.
            // Still parse every atom before any row can be evaluated.
            current = Some(parse_atom(atom)?.map_or(False, Atom));
        }
        match token {
            "not" if current.is_none() && !negated => negated = true,
            "(" if current.is_none() => {
                groups.push(std::mem::replace(&mut group, ListGroup::new(negated)));
                negated = false;
            }
            ")" if !negated => {
                let child = group.finish(current.take().ok_or_else(invalid)?);
                group = groups.pop().ok_or_else(invalid)?;
                current = Some(child);
            }
            "and" | "or" if mask[..start].ends_with(' ') && mask[end..].starts_with(' ') => {
                let term = current.take().ok_or_else(invalid)?;
                if token == "and" {
                    group.and.push(term);
                } else {
                    group.end_conjunction(term);
                }
            }
            "" if groups.is_empty() && !negated => {
                return Ok(group.finish(current.ok_or_else(invalid)?));
            }
            _ => return Err(invalid()),
        }
    }
    Err(invalid())
}

pub(crate) fn parse_user_filter(
    filter: &str,
    schemas: &Schemas,
) -> QidResult<ScimListFilter<ScimUserFilter>> {
    parse_list_filter(filter, |atom| parse_user_predicate(atom, schemas))
}

fn user_field<'a>(schemas: &'a Schemas, path: &str) -> Option<UserField<'a>> {
    use ScimCustomFilterKind::*;
    if let Some(field) = user_attribute(path) {
        return Some(UserField::BuiltIn(field));
    }
    let (schema, attr) = filter_attribute(schemas, path)?;
    let kind = match attr.r#type.as_str() {
        "string" if !attr.case_exact => CaselessString,
        "string" | "dateTime" | "binary" | "reference" => ExactString,
        "boolean" => Boolean,
        "integer" => Integer,
        "decimal" => Decimal,
        _ => return None,
    };
    Some(UserField::Custom(schema, attr, kind))
}

fn parse_user_predicate(filter: &str, schemas: &Schemas) -> QidResult<Option<ScimUserFilter>> {
    use EqFilterValue::{Bool, String};
    use ScimUserAttribute::*;
    let resolve = |path: &str| user_field(schemas, path);
    let (field, comparison) = if let Some(field) = parse_presence(filter, resolve)? {
        (field, None)
    } else {
        let (field, comparison, literal) = split_comparison_filter(filter, resolve)?;
        (field, Some((comparison, literal)))
    };
    let field = match field {
        UserField::BuiltIn(field) => field,
        UserField::Custom(schema, attr, kind) => {
            let Some((comparison, literal)) = comparison else {
                return Ok(Some(ScimUserFilter::Custom {
                    schema: schema.storage_key(),
                    attribute: attr.name.to_ascii_lowercase(),
                    multi_valued: attr.multi_valued,
                    predicate: ScimCustomFilter::Present,
                }));
            };
            let invalid = || QidError::BadRequest {
                message: format!(
                    "SCIM custom attribute filter requires a valid {} literal",
                    attr.r#type
                ),
            };
            let parse_literal = || {
                qid_core::web::parse_strict_json_value(literal.as_bytes())
                    .ok()
                    .filter(|raw| valid_scalar(&attr.r#type, raw))
                    .ok_or_else(invalid)
            };
            let predicate = match comparison {
                Comparison::Eq | Comparison::Ne => {
                    let value =
                        ScimCustomFilterValue::new(kind, &parse_literal()?).ok_or_else(invalid)?;
                    if comparison == Comparison::Eq {
                        ScimCustomFilter::Eq(value)
                    } else {
                        ScimCustomFilter::Ne(value)
                    }
                }
                Comparison::Range(op) => ScimCustomFilter::Range(
                    ScimNumericFilter::new(
                        kind.numeric().ok_or_else(|| comparison.unsupported())?,
                        op,
                        &parse_literal()?,
                    )
                    .ok_or_else(invalid)?,
                ),
                Comparison::Substring(op) if attr.r#type == "string" => {
                    ScimCustomFilter::Substring(ScimCustomSubstringFilter::new(
                        op,
                        attr.case_exact,
                        parse_literal()?.as_str().ok_or_else(invalid)?,
                    ))
                }
                _ => return Err(comparison.unsupported()),
            };
            return Ok(Some(ScimUserFilter::Custom {
                schema: schema.storage_key(),
                attribute: attr.name.to_ascii_lowercase(),
                multi_valued: attr.multi_valued,
                predicate,
            }));
        }
    };
    let Some((comparison, literal)) = comparison else {
        return Ok(Some(ScimUserFilter::Present(field)));
    };
    if matches!(comparison, Comparison::Range(_))
        || (matches!(field, EmailValue) && comparison == Comparison::Ne)
        || (matches!(field, Active) && matches!(comparison, Comparison::Substring(_)))
    {
        return Err(comparison.unsupported());
    }
    Ok(match (field, comparison, parse_eq_filter_value(literal)?) {
        (EmailValue, Comparison::Eq, String(value)) => Some(ScimUserFilter::EmailValue(value)),
        (EmailValue, Comparison::Substring(op), String(value)) => {
            Some(ScimUserFilter::EmailValueSubstring(op, value))
        }
        (UserName, Comparison::Eq, String(value)) => Some(ScimUserFilter::UserName(value)),
        (UserName, Comparison::Ne, String(value)) => Some(ScimUserFilter::UserNameNotEqual(value)),
        (Id, Comparison::Eq, String(value)) => Some(ScimUserFilter::Id(value)),
        (ExternalId, Comparison::Eq, String(value)) => Some(ScimUserFilter::ExternalId(value)),
        (Id, Comparison::Ne, String(value)) => Some(ScimUserFilter::IdNotEqual(value)),
        (ExternalId, Comparison::Ne, String(value)) => {
            Some(ScimUserFilter::ExternalIdNotEqual(value))
        }
        (Active, Comparison::Eq, Bool(value)) => Some(ScimUserFilter::Active(value)),
        (Active, Comparison::Ne, Bool(value)) => Some(ScimUserFilter::ActiveNotEqual(value)),
        (Enterprise(field), Comparison::Eq, String(value)) => {
            Some(ScimUserFilter::Enterprise(field, value))
        }
        (Enterprise(field), Comparison::Ne, String(value)) => {
            Some(ScimUserFilter::EnterpriseNotEqual(field, value))
        }
        (UserName, Comparison::Substring(op), String(value)) => {
            Some(ScimUserFilter::UserNameSubstring(op, value))
        }
        (Id, Comparison::Substring(op), String(value)) => {
            Some(ScimUserFilter::IdSubstring(op, value))
        }
        (ExternalId, Comparison::Substring(op), String(value)) => {
            Some(ScimUserFilter::ExternalIdSubstring(op, value))
        }
        (Enterprise(field), Comparison::Substring(op), String(value)) => {
            Some(ScimUserFilter::EnterpriseSubstring(field, op, value))
        }
        _ => None,
    })
}

pub(crate) fn parse_group_filter(filter: &str) -> QidResult<ScimListFilter<ScimGroupFilter>> {
    parse_list_filter(filter, parse_group_predicate)
}

fn parse_group_predicate(filter: &str) -> QidResult<Option<ScimGroupFilter>> {
    use ScimGroupAttribute::*;
    let group_attribute = |path: &str| {
        let attribute = qualified_attribute(path, CORE_GROUP_SCHEMA).unwrap_or(path);
        if attribute.eq_ignore_ascii_case("displayName") {
            Some(DisplayName)
        } else if attribute.eq_ignore_ascii_case("members.value") {
            Some(MemberValue)
        } else if attribute.eq_ignore_ascii_case("id") {
            Some(Id)
        } else if attribute.eq_ignore_ascii_case("externalId") {
            Some(ExternalId)
        } else {
            None
        }
    };
    if let Some(attribute) = parse_presence(filter, group_attribute)? {
        return Ok(Some(ScimGroupFilter::Present(attribute)));
    }
    let (field, comparison, literal) = split_comparison_filter(filter, group_attribute)?;
    if matches!(comparison, Comparison::Range(_))
        || (matches!(field, MemberValue) && comparison == Comparison::Ne)
    {
        return Err(comparison.unsupported());
    }
    Ok(match (field, comparison, parse_eq_filter_value(literal)?) {
        (MemberValue, Comparison::Eq, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::MemberValue(value))
        }
        (DisplayName, Comparison::Eq, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::DisplayName(value))
        }
        (DisplayName, Comparison::Ne, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::DisplayNameNotEqual(value))
        }
        (Id, Comparison::Eq, EqFilterValue::String(value)) => Some(ScimGroupFilter::Id(value)),
        (ExternalId, Comparison::Eq, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::ExternalId(value))
        }
        (Id, Comparison::Ne, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::IdNotEqual(value))
        }
        (ExternalId, Comparison::Ne, EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::ExternalIdNotEqual(value))
        }
        (field, Comparison::Substring(op), EqFilterValue::String(value)) => {
            Some(ScimGroupFilter::Substring(field, op, value))
        }
        _ => None,
    })
}
