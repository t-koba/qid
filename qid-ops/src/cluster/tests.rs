use super::*;

#[test]
fn leader_election_preserves_live_lease_and_elects_priority_candidate() {
    let nodes = vec![
        ClusterNode {
            id: "node-b".to_string(),
            region: "us-east-1".to_string(),
            priority: 20,
            last_seen_epoch: 100,
        },
        ClusterNode {
            id: "node-a".to_string(),
            region: "us-east-1".to_string(),
            priority: 10,
            last_seen_epoch: 100,
        },
    ];
    let lease = elect_leader(&nodes, None, 100, 30).unwrap().unwrap();

    assert_eq!(lease.leader_id, "node-a");
    assert_eq!(lease.term, 1);

    let preserved = elect_leader(&nodes, Some(&lease), 110, 30)
        .unwrap()
        .unwrap();
    assert_eq!(preserved, lease);
}

#[test]
fn tenant_sharding_assigns_deterministic_primary_and_replicas() {
    let shards = vec![
        TenantShard {
            id: "shard-a".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "shard-b".to_string(),
            region: "us-west-2".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "shard-c".to_string(),
            region: "eu-west-1".to_string(),
            weight: 50,
            writable: false,
        },
    ];

    let first = plan_tenant_shard("tenant-alpha", &shards, None, 2);
    let second = plan_tenant_shard("tenant-alpha", &shards, None, 2);

    assert_eq!(first, second);
    assert_eq!(first.status, TenantShardPlanStatus::Ready);
    assert!(first.primary_shard_id.is_some());
    assert_eq!(first.replica_shard_ids.len(), 2);
    assert!(
        !first
            .replica_shard_ids
            .contains(first.primary_shard_id.as_ref().unwrap())
    );
    assert_eq!(
        first.routing_key,
        Some(format!(
            "tenant:tenant-alpha:shard:{}",
            first.primary_shard_id.as_ref().unwrap()
        ))
    );
}

#[test]
fn tenant_sharding_honors_preferred_region_and_rejects_invalid_topology() {
    let shards = vec![
        TenantShard {
            id: "east-a".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "west-a".to_string(),
            region: "us-west-2".to_string(),
            weight: 100,
            writable: true,
        },
    ];
    let plan = plan_tenant_shard("tenant-beta", &shards, Some("us-west-2"), 1);

    assert_eq!(plan.status, TenantShardPlanStatus::Ready);
    assert_eq!(plan.primary_region.as_deref(), Some("us-west-2"));
    assert_eq!(plan.primary_shard_id.as_deref(), Some("west-a"));

    let rejected = plan_tenant_shard("tenant-beta", &shards, Some("ap-northeast-1"), 1);
    assert_eq!(rejected.status, TenantShardPlanStatus::Rejected);
    assert!(
        rejected
            .reasons
            .contains(&"no_writable_shard_in_preferred_region:ap-northeast-1".to_string())
    );

    let invalid = plan_tenant_shard(
        "",
        &[TenantShard {
            id: "bad".to_string(),
            region: "us-east-1".to_string(),
            weight: 0,
            writable: true,
        }],
        None,
        0,
    );
    assert_eq!(invalid.status, TenantShardPlanStatus::Rejected);
    assert!(invalid.reasons.contains(&"empty_tenant_id".to_string()));
    assert!(
        invalid
            .reasons
            .contains(&"shard_weight_zero:bad".to_string())
    );
}

#[test]
fn active_active_topology_requires_writable_cross_region_replicas() {
    let shards = vec![
        TenantShard {
            id: "east-a".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "west-a".to_string(),
            region: "us-west-2".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "eu-a".to_string(),
            region: "eu-west-1".to_string(),
            weight: 100,
            writable: true,
        },
    ];

    let plan = plan_active_active_topology(&shards, 3, 2);

    assert_eq!(plan.status, ActiveActiveTopologyStatus::Ready);
    assert_eq!(plan.region_count, 3);
    assert_eq!(plan.writable_region_count, 3);
    assert_eq!(plan.required_replica_count, 2);
    assert!(plan.reasons.is_empty());
}

#[test]
fn active_active_topology_rejects_single_region_and_read_only_writers() {
    let single_region = vec![
        TenantShard {
            id: "east-a".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: true,
        },
        TenantShard {
            id: "east-b".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: false,
        },
    ];

    let rejected = plan_active_active_topology(&single_region, 2, 1);

    assert_eq!(rejected.status, ActiveActiveTopologyStatus::Rejected);
    assert!(
        rejected
            .reasons
            .contains(&"insufficient_regions:1/2".to_string())
    );
    assert!(
        rejected
            .reasons
            .contains(&"insufficient_writable_regions:1/2".to_string())
    );
    assert!(
        rejected
            .reasons
            .contains(&"cross_region_replica_unavailable".to_string())
    );

    let no_writer = vec![
        TenantShard {
            id: "east-a".to_string(),
            region: "us-east-1".to_string(),
            weight: 100,
            writable: false,
        },
        TenantShard {
            id: "west-a".to_string(),
            region: "us-west-2".to_string(),
            weight: 100,
            writable: false,
        },
    ];
    let rejected = plan_active_active_topology(&no_writer, 2, 1);

    assert_eq!(rejected.status, ActiveActiveTopologyStatus::Rejected);
    assert!(
        rejected
            .reasons
            .contains(&"insufficient_writable_regions:0/2".to_string())
    );
    assert!(rejected.reasons.contains(&"no_writable_shard".to_string()));
}
