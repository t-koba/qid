//! Policy engine models: decisions, context, rules, expressions and the
//! engine traits, grouped by concern.

mod context;
mod decision;
mod engine;
mod expressions;
mod rules;

pub use context::PolicyContext;
pub use decision::{
    Decision, DecisionContextExtension, DecisionDetails, PepPolicyActions, TypedObligation,
};
pub use engine::{PolicyEngine, RebacEvaluator};
pub use expressions::Expression;
pub(crate) use expressions::{condition_matches, evaluate_expression};
pub use rules::{Condition, PolicyBundle, Rule, RuleType};

#[cfg(test)]
mod tests;
