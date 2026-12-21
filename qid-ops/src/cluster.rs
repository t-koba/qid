use crate::{bad_request, sha256_hex};
use qid_core::error::QidResult;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterNode {
    pub id: String,
    pub region: String,
    pub priority: u32,
    pub last_seen_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaderLease {
    pub leader_id: String,
    pub term: u64,
    pub expires_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantShard {
    pub id: String,
    pub region: String,
    pub weight: u32,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantShardPlan {
    pub status: TenantShardPlanStatus,
    pub tenant_id: String,
    pub primary_shard_id: Option<String>,
    pub primary_region: Option<String>,
    pub replica_shard_ids: Vec<String>,
    pub routing_key: Option<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TenantShardPlanStatus {
    Ready,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveActiveTopologyPlan {
    pub status: ActiveActiveTopologyStatus,
    pub shard_count: usize,
    pub region_count: usize,
    pub writable_shard_count: usize,
    pub writable_region_count: usize,
    pub required_region_count: usize,
    pub required_replica_count: usize,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActiveActiveTopologyStatus {
    Ready,
    Rejected,
}

pub fn plan_active_active_topology(
    shards: &[TenantShard],
    required_region_count: usize,
    required_replica_count: usize,
) -> ActiveActiveTopologyPlan {
    let mut reasons = validate_tenant_shards(shards);
    if shards.is_empty() {
        reasons.push("empty_shard_set".to_string());
    }
    if required_region_count < 2 {
        reasons.push("required_region_count_below_active_active_minimum".to_string());
    }

    let region_count = shards
        .iter()
        .filter(|shard| !shard.region.trim().is_empty())
        .map(|shard| shard.region.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let writable_regions = shards
        .iter()
        .filter(|shard| shard.writable && shard.weight > 0 && !shard.region.trim().is_empty())
        .map(|shard| shard.region.as_str())
        .collect::<BTreeSet<_>>();
    let writable_region_count = writable_regions.len();
    let writable_shard_count = shards
        .iter()
        .filter(|shard| shard.writable && shard.weight > 0)
        .count();

    if region_count < required_region_count {
        reasons.push(format!(
            "insufficient_regions:{region_count}/{required_region_count}"
        ));
    }
    if writable_region_count < required_region_count {
        reasons.push(format!(
            "insufficient_writable_regions:{writable_region_count}/{required_region_count}"
        ));
    }
    if writable_shard_count == 0 {
        reasons.push("no_writable_shard".to_string());
    }

    let minimum_shards = required_replica_count.saturating_add(1);
    if shards.len() < minimum_shards {
        reasons.push(format!(
            "insufficient_shards_for_replicas:{}/{}",
            shards.len(),
            minimum_shards
        ));
    }
    if required_replica_count > 0 {
        let has_cross_region_replica = shards.iter().any(|primary| {
            primary.writable
                && primary.weight > 0
                && shards.iter().any(|replica| {
                    replica.id != primary.id
                        && replica.weight > 0
                        && !replica.region.trim().is_empty()
                        && replica.region != primary.region
                })
        });
        if !has_cross_region_replica {
            reasons.push("cross_region_replica_unavailable".to_string());
        }
    }

    let status = if reasons.is_empty() {
        ActiveActiveTopologyStatus::Ready
    } else {
        ActiveActiveTopologyStatus::Rejected
    };

    ActiveActiveTopologyPlan {
        status,
        shard_count: shards.len(),
        region_count,
        writable_shard_count,
        writable_region_count,
        required_region_count,
        required_replica_count,
        reasons,
    }
}

pub fn plan_tenant_shard(
    tenant_id: &str,
    shards: &[TenantShard],
    preferred_region: Option<&str>,
    replica_count: usize,
) -> TenantShardPlan {
    let tenant_id = tenant_id.trim();
    let preferred_region = preferred_region
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut reasons = Vec::new();
    if tenant_id.is_empty() {
        reasons.push("empty_tenant_id".to_string());
    }
    if shards.is_empty() {
        reasons.push("empty_shard_set".to_string());
    }

    reasons.extend(validate_tenant_shards(shards));

    let candidate_shards = candidate_shards(shards, preferred_region);
    if candidate_shards.is_empty() {
        reasons.push(match preferred_region {
            Some(region) => format!("no_writable_shard_in_preferred_region:{region}"),
            None => "no_writable_shard".to_string(),
        });
    }

    if reasons.iter().any(|reason| {
        reason == "empty_tenant_id"
            || reason == "empty_shard_set"
            || reason == "no_writable_shard"
            || reason.starts_with("no_writable_shard_in_preferred_region:")
            || reason.starts_with("empty_shard_id")
            || reason.starts_with("shard_region_empty:")
            || reason.starts_with("shard_weight_zero:")
            || reason.starts_with("duplicate_shard_id:")
    }) {
        return TenantShardPlan {
            status: TenantShardPlanStatus::Rejected,
            tenant_id: tenant_id.to_string(),
            primary_shard_id: None,
            primary_region: None,
            replica_shard_ids: Vec::new(),
            routing_key: None,
            reasons,
        };
    }

    let primary = candidate_shards
        .into_iter()
        .max_by_key(|shard| tenant_shard_score(tenant_id, shard));
    let Some(primary) = primary else {
        return TenantShardPlan {
            status: TenantShardPlanStatus::Rejected,
            tenant_id: tenant_id.to_string(),
            primary_shard_id: None,
            primary_region: None,
            replica_shard_ids: Vec::new(),
            routing_key: None,
            reasons: vec!["no_writable_shard".to_string()],
        };
    };
    let replica_shard_ids = replica_shards(tenant_id, shards, &primary.id, replica_count);
    TenantShardPlan {
        status: TenantShardPlanStatus::Ready,
        tenant_id: tenant_id.to_string(),
        primary_shard_id: Some(primary.id.clone()),
        primary_region: Some(primary.region.clone()),
        replica_shard_ids,
        routing_key: Some(format!("tenant:{tenant_id}:shard:{}", primary.id)),
        reasons,
    }
}

fn candidate_shards<'a>(
    shards: &'a [TenantShard],
    preferred_region: Option<&str>,
) -> Vec<&'a TenantShard> {
    let writable = shards
        .iter()
        .filter(|shard| shard.writable && shard.weight > 0)
        .collect::<Vec<_>>();
    if let Some(region) = preferred_region {
        return writable
            .into_iter()
            .filter(|shard| shard.region == region)
            .collect();
    }
    writable
}

fn replica_shards(
    tenant_id: &str,
    shards: &[TenantShard],
    primary_shard_id: &str,
    replica_count: usize,
) -> Vec<String> {
    let mut candidates = shards
        .iter()
        .filter(|shard| shard.id != primary_shard_id && shard.weight > 0)
        .map(|shard| (tenant_shard_score(tenant_id, shard), shard.id.clone()))
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    candidates
        .into_iter()
        .take(replica_count)
        .map(|(_, id)| id)
        .collect()
}

fn validate_tenant_shards(shards: &[TenantShard]) -> Vec<String> {
    let mut reasons = Vec::new();
    let mut seen_ids = BTreeMap::new();
    for shard in shards {
        if shard.id.trim().is_empty() {
            reasons.push("empty_shard_id".to_string());
        }
        if shard.region.trim().is_empty() {
            reasons.push(format!("shard_region_empty:{}", shard.id));
        }
        if shard.weight == 0 {
            reasons.push(format!("shard_weight_zero:{}", shard.id));
        }
        if seen_ids.insert(shard.id.as_str(), ()).is_some() {
            reasons.push(format!("duplicate_shard_id:{}", shard.id));
        }
    }
    reasons
}

fn tenant_shard_score(tenant_id: &str, shard: &TenantShard) -> u128 {
    let hash = sha256_hex(format!("tenant-shard-v1:{tenant_id}:{}", shard.id));
    let score = u128::from_str_radix(&hash[..24], 16).unwrap_or(0);
    score.saturating_mul(shard.weight as u128)
}

pub fn elect_leader(
    nodes: &[ClusterNode],
    current_lease: Option<&LeaderLease>,
    now_epoch: u64,
    lease_ttl_seconds: u64,
) -> QidResult<Option<LeaderLease>> {
    if lease_ttl_seconds == 0 {
        return Err(bad_request("Leader lease TTL must be greater than zero"));
    }
    if let Some(lease) = current_lease
        && lease.expires_at_epoch > now_epoch
        && nodes.iter().any(|node| node.id == lease.leader_id)
    {
        return Ok(Some(lease.clone()));
    }

    let Some(candidate) = nodes
        .iter()
        .filter(|node| now_epoch.saturating_sub(node.last_seen_epoch) <= lease_ttl_seconds)
        .min_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)))
    else {
        return Ok(None);
    };

    Ok(Some(LeaderLease {
        leader_id: candidate.id.clone(),
        term: current_lease.map(|lease| lease.term + 1).unwrap_or(1),
        expires_at_epoch: now_epoch + lease_ttl_seconds,
    }))
}

#[cfg(test)]
#[path = "cluster/tests.rs"]
mod tests;
