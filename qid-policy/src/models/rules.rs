use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

use super::context::{FieldKind, PolicyField};
use super::decision::{Decision, PepPolicyActions};
use super::expressions::Expression;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundle {
    pub version: String,
    pub rules: Vec<Rule>,
    pub default_decision: Decision,
}

impl PolicyBundle {
    /// Distinct concrete action names the bundle can match, sorted: every
    /// rule action and nested `MatchAction` except the `*` wildcard,
    /// plus literal `resource.action` values (including `*`) from
    /// equality/membership conditions (`equals`/`==`/`contains`/`has` with a
    /// string value, `in`/`member_of` with a string or string-array value).
    /// Glob-pattern conditions (`like`/`matches`) name no concrete action
    /// and are not enumerated.
    pub fn named_actions(&self) -> Vec<String> {
        let mut actions = std::collections::BTreeSet::new();
        for rule in &self.rules {
            if rule.action != "*" {
                actions.insert(rule.action.clone());
            }
            for condition in &rule.conditions {
                collect_condition_actions(condition, &mut actions);
            }
            if let Some(expression) = rule.expression.as_ref() {
                collect_expression_actions(expression, &mut actions);
            }
        }
        actions.into_iter().collect()
    }
}

/// Collect actions named by `resource.action` equality/membership
/// conditions. Only the `resource.action` field (with or without the
/// `context.` prefix) is enumerated; other fields name no action. Equality
/// operators (`equals`/`==`/`contains`/`has`) contribute a string value,
/// membership operators (`in`/`member_of`) contribute a string value or each
/// string element of an array value. Other operators contribute nothing.
fn collect_condition_actions(condition: &Condition, into: &mut std::collections::BTreeSet<String>) {
    let normalized = condition
        .field
        .strip_prefix("context.")
        .unwrap_or(&condition.field);
    if normalized != "resource.action" {
        return;
    }
    match (condition.op.as_str(), &condition.value) {
        ("equals" | "==" | "contains" | "has" | "in" | "member_of", Value::String(action)) => {
            into.insert(action.clone());
        }
        ("in" | "member_of", Value::Array(items)) => {
            into.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
        }
        _ => {}
    }
}

/// Collect actions named by `MatchAction` expressions and `resource.action`
/// conditions, recursing through boolean combinators. Other expression
/// shapes name no action.
fn collect_expression_actions(
    expression: &Expression,
    into: &mut std::collections::BTreeSet<String>,
) {
    match expression {
        Expression::MatchAction { action } => {
            if action != "*" {
                into.insert(action.clone());
            }
        }
        Expression::And { and } => {
            for nested in and {
                collect_expression_actions(nested, into);
            }
        }
        Expression::Or { or } => {
            for nested in or {
                collect_expression_actions(nested, into);
            }
        }
        Expression::Not { not } => collect_expression_actions(not, into),
        Expression::Condition(condition) => collect_condition_actions(condition, into),
        Expression::InGroup { .. } | Expression::RebacCheck { .. } => {}
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(rename = "type")]
    pub rule_type: RuleType,
    pub action: String,
    #[serde(default)]
    pub resource_host: Option<String>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<Expression>,
    #[serde(default)]
    pub rate_limit_profile: Option<String>,
    #[serde(default)]
    pub inject_headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub pep: PepPolicyActions,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleType {
    Allow,
    Forbid,
    StepUp,
}

#[derive(Debug, Clone)]
pub struct Condition {
    pub field: String,
    pub op: String,
    pub value: Value,
}

/// Operators that `condition_matches` evaluates. Keep the two lists together:
/// an operator accepted here but unknown to the evaluator would silently make
/// a rule stop matching, which disables a typo'd forbid rule.
const CONDITION_OPERATORS: &[&str] = &[
    "equals",
    "==",
    "contains",
    "has",
    "in",
    "member_of",
    "like",
    "matches",
    "lt",
    "<",
    "gt",
    ">",
    "gte",
    ">=",
    "lte",
    "<=",
];

fn validate_condition_operator(op: &str) -> Result<(), String> {
    if CONDITION_OPERATORS.contains(&op) {
        Ok(())
    } else {
        Err(format!("unknown policy condition operator `{op}`"))
    }
}

fn operator_supports_kind(op: &str, kind: FieldKind) -> bool {
    match kind {
        FieldKind::Text => matches!(
            op,
            "equals" | "==" | "contains" | "has" | "in" | "member_of" | "like" | "matches"
        ),
        FieldKind::Number => matches!(
            op,
            "equals"
                | "=="
                | "in"
                | "member_of"
                | "lt"
                | "<"
                | "gt"
                | ">"
                | "gte"
                | ">="
                | "lte"
                | "<="
        ),
    }
}

fn scalar_matches_kind(value: &Value, kind: FieldKind) -> bool {
    match kind {
        FieldKind::Text => value.is_string(),
        FieldKind::Number => value.is_number(),
    }
}

pub(super) fn validate_condition(condition: &Condition) -> Result<(), String> {
    validate_condition_operator(&condition.op)?;
    let field = PolicyField::parse(&condition.field)
        .ok_or_else(|| format!("unknown policy condition field `{}`", condition.field))?;
    let kind = field.kind();
    if !operator_supports_kind(&condition.op, kind) {
        return Err(format!(
            "policy condition field `{}` does not support operator `{}`",
            condition.field, condition.op
        ));
    }
    let shape_ok = match condition.op.as_str() {
        "in" | "member_of" => match &condition.value {
            Value::Array(items) => {
                !items.is_empty() && items.iter().all(|item| scalar_matches_kind(item, kind))
            }
            value => scalar_matches_kind(value, kind),
        },
        _ => scalar_matches_kind(&condition.value, kind),
    };
    if shape_ok {
        Ok(())
    } else {
        let expected = match (condition.op.as_str(), kind) {
            ("in" | "member_of", FieldKind::Text) => "a string or non-empty list of strings",
            ("in" | "member_of", FieldKind::Number) => "a number or non-empty list of numbers",
            (_, FieldKind::Text) => "a string value",
            (_, FieldKind::Number) => "a number value",
        };
        Err(format!(
            "policy condition operator `{}` on field `{}` requires {expected}",
            condition.op, condition.field
        ))
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawCondition {
            field: String,
            op: String,
            value: Value,
        }

        let raw = RawCondition::deserialize(deserializer)?;
        let condition = Self {
            field: raw.field,
            op: raw.op,
            value: raw.value,
        };
        validate_condition(&condition).map_err(serde::de::Error::custom)?;
        Ok(condition)
    }
}
