use std::sync::Arc;

use crate::models::{
    Decision, DecisionDetails, PepPolicyActions, PolicyBundle, PolicyContext, PolicyEngine,
    RebacEvaluator, Rule, RuleType, condition_matches, evaluate_expression,
};

#[derive(Clone)]
pub struct NativePolicyEngine {
    bundle: Option<PolicyBundle>,
    bundle_id: String,
    rebac_evaluator: Option<Arc<dyn RebacEvaluator>>,
}

impl NativePolicyEngine {
    pub fn new() -> Self {
        Self {
            bundle: None,
            bundle_id: "default".to_string(),
            rebac_evaluator: None,
        }
    }

    pub fn load(&mut self, bundle: PolicyBundle, bundle_id: impl Into<String>) {
        self.bundle = Some(bundle);
        self.bundle_id = bundle_id.into();
    }

    /// Attach a ReBAC evaluator so that rules containing
    /// `Expression::RebacCheck` can be evaluated.
    pub fn with_rebac_evaluator(mut self, evaluator: Arc<dyn RebacEvaluator>) -> Self {
        self.rebac_evaluator = Some(evaluator);
        self
    }
}

impl Default for NativePolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for NativePolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativePolicyEngine")
            .field("bundle_id", &self.bundle_id)
            .field("has_bundle", &self.bundle.is_some())
            .field("has_rebac", &self.rebac_evaluator.is_some())
            .finish()
    }
}

#[async_trait::async_trait]
impl PolicyEngine for NativePolicyEngine {
    async fn decide(&self, ctx: &PolicyContext) -> DecisionDetails {
        let _start = std::time::Instant::now();
        let mut matched_rules: Vec<String> = Vec::new();
        let mut trace: Vec<String> = Vec::new();

        if let Some(bundle) = &self.bundle {
            if let Some(details) = self
                .evaluate_forbid_rules(bundle, ctx, _start, &mut matched_rules, &mut trace)
                .await
            {
                return details;
            }
            if let Some(details) = self
                .evaluate_step_up_rules(bundle, ctx, _start, &mut matched_rules, &mut trace)
                .await
            {
                return details;
            }
            if let Some(details) = self
                .evaluate_allow_rules(bundle, ctx, _start, &mut matched_rules, &mut trace)
                .await
            {
                return details;
            }
        }

        self.default_decision(_start, matched_rules, trace)
    }
}

impl NativePolicyEngine {
    /// Evaluate every forbid rule in order, denying on the first match or
    /// indeterminate outcome.
    async fn evaluate_forbid_rules(
        &self,
        bundle: &PolicyBundle,
        ctx: &PolicyContext,
        start: std::time::Instant,
        matched_rules: &mut Vec<String>,
        trace: &mut Vec<String>,
    ) -> Option<DecisionDetails> {
        for rule in &bundle.rules {
            if rule.rule_type != RuleType::Forbid {
                continue;
            }
            trace.push(format!("Evaluating forbid rule: {}", rule.name));
            let outcome = rule_matches(rule, ctx, self.rebac_evaluator.as_deref()).await;
            match outcome {
                RuleEvaluation::NoMatch => trace.push(format!("Rule {}: no match", rule.name)),
                RuleEvaluation::Match | RuleEvaluation::Indeterminate => {
                    if outcome == RuleEvaluation::Match {
                        matched_rules.push(rule.name.clone());
                        trace.push(format!("Rule {}: MATCH (forbid)", rule.name));
                    } else {
                        trace.push(format!(
                            "Rule {}: INDETERMINATE (forbid; failing closed)",
                            rule.name
                        ));
                    }
                    record_metrics(start);
                    return Some(DecisionDetails {
                        obligations: Vec::new(),
                        context: None,
                        decision: Decision::Deny,
                        policy_id: rule.name.clone(),
                        rate_limit_profile: None,
                        policy_tags: vec![format!("qid:forbid:{}", rule.name)],
                        inject_headers: None,
                        pep: rule.pep.clone(),
                        matched_rules: std::mem::take(matched_rules),
                        trace: std::mem::take(trace),
                    });
                }
            }
        }
        None
    }

    /// Evaluate every step-up rule in order, returning a step-up decision on
    /// the first match and denying on the first indeterminate outcome.
    async fn evaluate_step_up_rules(
        &self,
        bundle: &PolicyBundle,
        ctx: &PolicyContext,
        start: std::time::Instant,
        matched_rules: &mut Vec<String>,
        trace: &mut Vec<String>,
    ) -> Option<DecisionDetails> {
        for rule in &bundle.rules {
            if rule.rule_type != RuleType::StepUp {
                continue;
            }
            trace.push(format!("Evaluating step-up rule: {}", rule.name));
            let outcome = rule_matches(rule, ctx, self.rebac_evaluator.as_deref()).await;
            match outcome {
                RuleEvaluation::NoMatch => trace.push(format!("Rule {}: no match", rule.name)),
                RuleEvaluation::Match => {
                    trace.push(format!("Rule {}: MATCH (step-up)", rule.name));
                    matched_rules.push(rule.name.clone());
                    record_metrics(start);
                    return Some(DecisionDetails {
                        obligations: Vec::new(),
                        context: None,
                        decision: Decision::StepUp,
                        policy_id: rule.name.clone(),
                        rate_limit_profile: None,
                        policy_tags: vec![format!("qid:step-up:{}", rule.name)],
                        inject_headers: None,
                        pep: rule.pep.clone(),
                        matched_rules: std::mem::take(matched_rules),
                        trace: std::mem::take(trace),
                    });
                }
                RuleEvaluation::Indeterminate => {
                    trace.push(format!(
                        "Rule {}: INDETERMINATE (step-up; failing closed)",
                        rule.name
                    ));
                    record_metrics(start);
                    return Some(DecisionDetails {
                        obligations: Vec::new(),
                        context: None,
                        decision: Decision::Deny,
                        policy_id: rule.name.clone(),
                        rate_limit_profile: None,
                        policy_tags: vec![format!("qid:indeterminate:{}", rule.name)],
                        inject_headers: None,
                        pep: rule.pep.clone(),
                        matched_rules: std::mem::take(matched_rules),
                        trace: std::mem::take(trace),
                    });
                }
            }
        }
        None
    }

    /// Evaluate every allow rule in order, granting on the first match.
    async fn evaluate_allow_rules(
        &self,
        bundle: &PolicyBundle,
        ctx: &PolicyContext,
        start: std::time::Instant,
        matched_rules: &mut Vec<String>,
        trace: &mut Vec<String>,
    ) -> Option<DecisionDetails> {
        for rule in &bundle.rules {
            if rule.rule_type != RuleType::Allow {
                continue;
            }
            trace.push(format!("Evaluating allow rule: {}", rule.name));
            match rule_matches(rule, ctx, self.rebac_evaluator.as_deref()).await {
                RuleEvaluation::Match => {
                    trace.push(format!("Rule {}: MATCH (allow)", rule.name));
                    matched_rules.push(rule.name.clone());
                    record_metrics(start);
                    return Some(DecisionDetails {
                        obligations: Vec::new(),
                        context: None,
                        decision: Decision::Allow,
                        policy_id: rule.name.clone(),
                        rate_limit_profile: rule.rate_limit_profile.clone(),
                        policy_tags: vec![format!("qid:allow:{}", rule.name)],
                        inject_headers: rule.inject_headers.clone(),
                        pep: rule.pep.clone(),
                        matched_rules: std::mem::take(matched_rules),
                        trace: std::mem::take(trace),
                    });
                }
                RuleEvaluation::NoMatch => {
                    trace.push(format!("Rule {}: no match", rule.name));
                }
                RuleEvaluation::Indeterminate => {
                    trace.push(format!(
                        "Rule {}: INDETERMINATE (allow; not granting)",
                        rule.name
                    ));
                }
            }
        }
        None
    }

    /// Fall back to the bundle's configured default when no rule decided.
    fn default_decision(
        &self,
        start: std::time::Instant,
        matched_rules: Vec<String>,
        mut trace: Vec<String>,
    ) -> DecisionDetails {
        // No rule matched: honor the bundle's configured default instead of
        // silently denying. Indeterminate forbid/step-up rules were denied
        // above; without a bundle there is no configuration to honor.
        let default = self
            .bundle
            .as_ref()
            .map(|bundle| bundle.default_decision.clone())
            .unwrap_or(Decision::Deny);
        trace.push(format!("No matching rule; default {}", default.as_str()));
        record_metrics(start);
        DecisionDetails {
            obligations: Vec::new(),
            context: None,
            decision: default.clone(),
            policy_id: self.bundle_id.clone(),
            rate_limit_profile: None,
            policy_tags: vec![format!("qid:default-{}", default.as_str())],
            inject_headers: None,
            pep: PepPolicyActions::default(),
            matched_rules,
            trace,
        }
    }
}

fn record_metrics(start: std::time::Instant) {
    metrics::histogram!("qid_policy_decision_duration_seconds")
        .record(start.elapsed().as_secs_f64());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleEvaluation {
    Match,
    NoMatch,
    Indeterminate,
}

async fn rule_matches(
    rule: &Rule,
    ctx: &PolicyContext,
    rebac: Option<&dyn RebacEvaluator>,
) -> RuleEvaluation {
    // A known false predicate rules out the whole conjunction. Missing
    // required evidence stays indeterminate so restrictive rules can fail
    // closed instead of being bypassed by an allow rule or default.
    let mut indeterminate = false;
    if ctx.resource_action.is_none() {
        indeterminate = true;
    } else if !ctx.action_matches(&rule.action) {
        return RuleEvaluation::NoMatch;
    }

    if let Some(ref host_pattern) = rule.resource_host {
        match ctx.resource_host.as_deref() {
            Some(_) if ctx.host_matches(host_pattern) => {}
            Some(_) => return RuleEvaluation::NoMatch,
            None => indeterminate = true,
        }
    }

    for condition in &rule.conditions {
        match condition_matches(condition, ctx) {
            Some(true) => {}
            Some(false) => return RuleEvaluation::NoMatch,
            None => indeterminate = true,
        }
    }

    if let Some(ref expr) = rule.expression {
        match evaluate_expression(expr, ctx, rebac).await {
            Some(true) => {}
            Some(false) => return RuleEvaluation::NoMatch,
            None => indeterminate = true,
        }
    }

    if indeterminate {
        RuleEvaluation::Indeterminate
    } else {
        RuleEvaluation::Match
    }
}

#[cfg(test)]
mod tests;
