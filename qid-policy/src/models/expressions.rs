use serde::Deserialize;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::future::Future;
use std::pin::Pin;

use super::context::{PolicyContext, glob_match};
use super::engine::RebacEvaluator;
use super::rules::{Condition, validate_condition};

/// A policy expression.
///
/// The JSON shape is strict: the keys an object carries select exactly one
/// variant, and an unknown key, a missing key, or a wrong value type is
/// rejected with the offending key named. A mistyped bundle therefore
/// fails to load instead of silently widening the rule that carries it.
#[derive(Debug, Clone)]
pub enum Expression {
    Condition(Condition),
    And {
        and: Vec<Expression>,
    },
    Or {
        or: Vec<Expression>,
    },
    Not {
        not: Box<Expression>,
    },
    InGroup {
        in_group: String,
    },
    MatchAction {
        action: String,
    },
    /// Evaluate a ReBAC relationship check.
    ///
    /// The subject_id is taken from `PolicyContext.subject_id`.
    RebacCheck {
        namespace: String,
        object_id: String,
        relation: String,
        subject_namespace: String,
    },
}

/// The key set of every expression variant. The sets are disjoint, so the
/// keys an object carries select at most one variant.
const EXPRESSION_SHAPES: &[(&str, &[&str])] = &[
    ("and", &["and"]),
    ("or", &["or"]),
    ("not", &["not"]),
    ("in_group", &["in_group"]),
    ("action", &["action"]),
    ("condition", &["field", "op", "value"]),
    (
        "rebac",
        &["namespace", "object_id", "relation", "subject_namespace"],
    ),
];

impl<'de> Deserialize<'de> for Expression {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        parse_expression(&value).map_err(serde::de::Error::custom)
    }
}

impl Expression {
    pub fn from_value(v: &Value) -> Option<Self> {
        serde_json::from_value(v.clone()).ok()
    }
}

/// Parse one expression from its JSON form.
///
/// The object must carry exactly the keys of one variant: `and`, `or`,
/// `not`, `in_group`, `action`, the condition keys `field`/`op`/`value`,
/// or the ReBAC keys. Every rejection names the key at fault.
fn parse_expression(value: &Value) -> Result<Expression, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "policy expression must be a JSON object".to_string())?;

    let known: Vec<&str> = EXPRESSION_SHAPES
        .iter()
        .flat_map(|(_, keys)| keys.iter().copied())
        .collect();
    if let Some(unknown) = object
        .keys()
        .map(String::as_str)
        .find(|key| !known.contains(key))
    {
        return Err(format!("policy expression has unknown key `{unknown}`"));
    }

    let selected: Vec<(&str, &[&str])> = EXPRESSION_SHAPES
        .iter()
        .copied()
        .filter(|(_, keys)| keys.iter().any(|key| object.contains_key(*key)))
        .collect();
    let (name, _) = match selected.as_slice() {
        [selected] => *selected,
        [] => {
            return Err(
                "policy expression must carry `and`, `or`, `not`, `in_group`, `action`, `field`, or `namespace`"
                    .to_string(),
            )
        }
        _ => {
            let mut names = selected.iter().map(|(name, _)| *name);
            return Err(format!(
                "policy expression mixes `{}` with `{}`",
                names.next().unwrap_or_default(),
                names.next().unwrap_or_default()
            ));
        }
    };

    match name {
        "and" => Ok(Expression::And {
            and: expression_list(object, "and")?,
        }),
        "or" => Ok(Expression::Or {
            or: expression_list(object, "or")?,
        }),
        "not" => Ok(Expression::Not {
            not: Box::new(parse_expression(expression_value(object, "not")?)?),
        }),
        "in_group" => Ok(Expression::InGroup {
            in_group: expression_string(object, "in_group")?,
        }),
        "action" => Ok(Expression::MatchAction {
            action: expression_string(object, "action")?,
        }),
        "condition" => {
            let condition = Condition {
                field: expression_string(object, "field")?,
                op: expression_string(object, "op")?,
                value: expression_value(object, "value")?.clone(),
            };
            validate_condition(&condition)?;
            Ok(Expression::Condition(condition))
        }
        "rebac" => Ok(Expression::RebacCheck {
            namespace: expression_string(object, "namespace")?,
            object_id: expression_string(object, "object_id")?,
            relation: expression_string(object, "relation")?,
            subject_namespace: expression_string(object, "subject_namespace")?,
        }),
        _ => unreachable!("the expression shape table and the parser disagree"),
    }
}

/// Read one required key of an expression object.
fn expression_value<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a Value, String> {
    object
        .get(key)
        .ok_or_else(|| format!("policy expression is missing key `{key}`"))
}

/// Read one required string key of an expression object.
fn expression_string(object: &Map<String, Value>, key: &str) -> Result<String, String> {
    match expression_value(object, key)? {
        Value::String(value) => Ok(value.clone()),
        _ => Err(format!("policy expression key `{key}` must be a string")),
    }
}

/// Read one required list key of an expression object.
fn expression_list(object: &Map<String, Value>, key: &str) -> Result<Vec<Expression>, String> {
    let items = match expression_value(object, key)? {
        Value::Array(items) => items,
        _ => return Err(format!("policy expression key `{key}` must be a list")),
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            parse_expression(item)
                .map_err(|error| format!("policy expression key `{key}` entry {index}: {error}"))
        })
        .collect()
}

/// Order two JSON numbers without lossy coercion: exact unsigned
/// comparison first (the shape of every numeric context field), then exact
/// signed comparison, then floating point only when a fractional operand is
/// actually involved. Returns `None` when the operands cannot be ordered.
fn numeric_compare(a: &serde_json::Number, b: &serde_json::Number) -> Option<Ordering> {
    if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
        return Some(x.cmp(&y));
    }
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return Some(x.cmp(&y));
    }
    let (x, y) = (a.as_f64()?, b.as_f64()?);
    x.partial_cmp(&y)
}

/// Whether a condition holds: `Some(true/false)` on present evidence,
/// `None` when the referenced field is absent. Absent evidence never
/// satisfies a rule on its own — not even under negation.
pub(crate) fn condition_matches(condition: &Condition, ctx: &PolicyContext) -> Option<bool> {
    let value = ctx.resolve_field_path(&condition.field)?;

    Some(match condition.op.as_str() {
        "equals" | "==" => value.iter().any(|v| v == &condition.value),
        "contains" | "has" => value.iter().any(|v| match (v, &condition.value) {
            (Value::String(s), Value::String(target)) => s == target,
            _ => false,
        }),
        // Test the resolved field, whether the condition value is a list or a
        // scalar. Group membership has its own `Expression::InGroup` and is
        // also reachable here when `field` is `group`/`groups`; unconditionally
        // consulting `ctx.groups` would make a rule written for `roles`,
        // `posture` or `entitlements` match on an unrelated group instead
        // (fail-open in the PDP).
        "in" | "member_of" => match &condition.value {
            Value::Array(arr) => value.iter().any(|v| arr.contains(v)),
            scalar => value.iter().any(|v| v == scalar),
        },
        // Wildcard operators apply to every value of a multi-valued field;
        // inspecting only the first entry would let members later in the list
        // bypass a forbid rule.
        "like" | "matches" => match &condition.value {
            Value::String(pattern) => value.iter().any(|v| match v {
                Value::String(s) => glob_match(pattern, s),
                _ => false,
            }),
            _ => false,
        },
        "lt" | "<" => match (value.first(), &condition.value) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                numeric_compare(a, b).is_some_and(|ord| ord == Ordering::Less)
            }
            _ => false,
        },
        "gt" | ">" => match (value.first(), &condition.value) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                numeric_compare(a, b).is_some_and(|ord| ord == Ordering::Greater)
            }
            _ => false,
        },
        "gte" | ">=" => match (value.first(), &condition.value) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                numeric_compare(a, b).is_some_and(|ord| ord != Ordering::Less)
            }
            _ => false,
        },
        "lte" | "<=" => match (value.first(), &condition.value) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                numeric_compare(a, b).is_some_and(|ord| ord != Ordering::Greater)
            }
            _ => false,
        },
        _ => return None,
    })
}

/// Evaluate an expression with Kleene three-valued logic: `Some(true)`
/// only on positively established evidence, `Some(false)` on established
/// counter-evidence, and `None` when an input is absent. In particular
/// `Not` over absent evidence is unknown — never a match — so missing risk
/// or authentication age cannot satisfy a rule through negation either.
pub(crate) fn evaluate_expression<'a>(
    expr: &'a Expression,
    ctx: &'a PolicyContext,
    rebac: Option<&'a dyn RebacEvaluator>,
) -> Pin<Box<dyn Future<Output = Option<bool>> + Send + 'a>> {
    Box::pin(async move {
        match expr {
            Expression::Condition(c) => condition_matches(c, ctx),
            Expression::And { and } => {
                let mut unknown = false;
                for e in and {
                    match evaluate_expression(e, ctx, rebac).await {
                        Some(false) => return Some(false),
                        None => unknown = true,
                        Some(true) => {}
                    }
                }
                // Absent evidence keeps the conjunction unknown, never false:
                // only established counter-evidence (above) denies the match.
                if unknown { None } else { Some(true) }
            }
            Expression::Or { or } => {
                let mut unknown = false;
                for e in or {
                    match evaluate_expression(e, ctx, rebac).await {
                        Some(true) => return Some(true),
                        None => unknown = true,
                        Some(false) => {}
                    }
                }
                // Absent evidence keeps the disjunction unknown, never true:
                // only established evidence (above) grants the match.
                if unknown { None } else { Some(false) }
            }
            Expression::Not { not } => evaluate_expression(not, ctx, rebac).await.map(|v| !v),
            Expression::InGroup { in_group } => Some(ctx.in_group(in_group)),
            Expression::MatchAction { action } => ctx
                .resource_action
                .as_deref()
                .map(|_| ctx.action_matches(action)),
            Expression::RebacCheck {
                namespace,
                object_id,
                relation,
                subject_namespace,
            } => {
                let rebac = rebac?;
                let subject_id = ctx.subject_id.as_deref()?;
                // Storage failures stay unknown (`None`), never positive or
                // negative evidence, so `Not` over a failed check remains
                // unknown and cannot satisfy a rule.
                rebac
                    .check(
                        namespace,
                        object_id,
                        relation,
                        subject_namespace,
                        subject_id,
                    )
                    .await
                    .ok()
            }
        }
    })
}
