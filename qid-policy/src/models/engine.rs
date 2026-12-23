use qid_core::error::QidResult;

use super::context::PolicyContext;
use super::decision::DecisionDetails;

#[async_trait::async_trait]
pub trait PolicyEngine: Send + Sync {
    async fn decide(&self, ctx: &PolicyContext) -> DecisionDetails;
    async fn explain(&self, ctx: &PolicyContext) -> DecisionDetails {
        self.decide(ctx).await
    }
}

/// Async evaluator for ReBAC relationship checks.
///
/// Used by the policy engine to evaluate relationship tuples during
/// rule matching.  Implementations typically call the ReBAC `check`
/// function over a `RebacRepository`.
///
/// A storage failure is reported as `Err` and the policy expression
/// evaluator maps it to unknown (`None`): it is neither positive nor
/// counter-evidence, so `Not` over a failed check stays unknown and never
/// satisfies a rule. Only `Ok(true)` / `Ok(false)` establish evidence.
#[async_trait::async_trait]
pub trait RebacEvaluator: Send + Sync {
    async fn check(
        &self,
        namespace: &str,
        object_id: &str,
        relation: &str,
        subject_namespace: &str,
        subject_id: &str,
    ) -> QidResult<bool>;
}
