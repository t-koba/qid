use super::*;
use std::collections::{HashMap, HashSet};

pub fn build_access_review_campaign(
    id: impl Into<String>,
    reviewer: impl Into<String>,
    assignments: &HashMap<String, Vec<String>>,
    catalog: &[Entitlement],
    dormant_subjects: &[String],
    orphan_subjects: &[String],
) -> AccessReviewCampaign {
    let dormant: HashSet<&str> = dormant_subjects.iter().map(String::as_str).collect();
    let orphan: HashSet<&str> = orphan_subjects.iter().map(String::as_str).collect();
    let high_risk: HashSet<&str> = catalog
        .iter()
        .filter(|entitlement| entitlement.risk_level >= EntitlementRiskLevel::High)
        .map(|entitlement| entitlement.id.as_str())
        .collect();

    let mut subjects = assignments
        .iter()
        .map(|(subject, entitlements)| {
            let mut reasons = Vec::new();
            if dormant.contains(subject.as_str()) {
                reasons.push("dormant_subject".to_string());
            }
            if orphan.contains(subject.as_str()) {
                reasons.push("orphan_subject".to_string());
            }
            if entitlements
                .iter()
                .any(|entitlement| high_risk.contains(entitlement.as_str()))
            {
                reasons.push("high_risk_entitlement".to_string());
            }
            for conflict in sod_conflicts(entitlements, catalog) {
                reasons.push(format!("sod_conflict:{conflict}"));
            }

            let recommendation = if reasons
                .iter()
                .any(|reason| reason == "orphan_subject" || reason.starts_with("sod_conflict:"))
            {
                AccessReviewRecommendation::Revoke
            } else if reasons.is_empty() {
                AccessReviewRecommendation::Certify
            } else {
                AccessReviewRecommendation::Investigate
            };

            AccessReviewSubject {
                subject: subject.clone(),
                entitlements: entitlements.clone(),
                recommendation,
                reasons,
            }
        })
        .collect::<Vec<_>>();
    subjects.sort_by(|a, b| a.subject.cmp(&b.subject));

    AccessReviewCampaign {
        id: id.into(),
        reviewer: reviewer.into(),
        subjects,
    }
}
