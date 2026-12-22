use super::*;
use qid_storage::FileRepository;
use tempfile::TempDir;

async fn make_repo() -> (FileRepository, TempDir) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("test_rebac.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    (repo, dir)
}

/// Helper to insert a relationship tuple.
async fn insert(repo: &FileRepository, t: RelationshipTuple) {
    write_tuples(repo, &[t]).await.unwrap();
}

/// Helper to make a direct subject tuple.
fn direct(
    namespace: &str,
    object_id: &str,
    relation: &str,
    subject_ns: &str,
    subject_id: &str,
) -> RelationshipTuple {
    RelationshipTuple {
        namespace: namespace.to_string(),
        object_id: object_id.to_string(),
        relation: relation.to_string(),
        subject_namespace: subject_ns.to_string(),
        subject_id: subject_id.to_string(),
        subject_relation: String::new(),
        created_at_epoch_seconds: now_seconds(),
    }
}

/// Helper to make a userset (group) subject tuple.
fn userset(
    namespace: &str,
    object_id: &str,
    relation: &str,
    subject_ns: &str,
    subject_id: &str,
    sub_rel: &str,
) -> RelationshipTuple {
    RelationshipTuple {
        namespace: namespace.to_string(),
        object_id: object_id.to_string(),
        relation: relation.to_string(),
        subject_namespace: subject_ns.to_string(),
        subject_id: subject_id.to_string(),
        subject_relation: sub_rel.to_string(),
        created_at_epoch_seconds: now_seconds(),
    }
}

fn count_alice_leaves(node: &ExpandNode) -> usize {
    match node {
        ExpandNode::Leaf { subject_id, .. } => usize::from(subject_id == "alice"),
        ExpandNode::Branch { children, .. } => children.iter().map(count_alice_leaves).sum(),
    }
}

struct ReadCountingRepository {
    tuples: Vec<RelationshipTuple>,
    reads: std::sync::atomic::AtomicUsize,
    max_reads: usize,
    limits: std::sync::Mutex<Vec<usize>>,
}

impl ReadCountingRepository {
    fn new(tuples: Vec<RelationshipTuple>, max_reads: usize) -> Self {
        Self {
            tuples,
            reads: std::sync::atomic::AtomicUsize::new(0),
            max_reads,
            limits: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl RebacRepository for ReadCountingRepository {
    async fn create_relationship_tuple(&self, _: &RelationshipTuple) -> QidResult<()> {
        unreachable!("read-only expansion fixture")
    }

    async fn delete_relationship_tuple(&self, _: &RelationshipTuple) -> QidResult<()> {
        unreachable!("read-only expansion fixture")
    }

    async fn list_relationship_tuples_bounded(
        &self,
        namespace: &str,
        object_id: &str,
        relation: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<RelationshipTuple>> {
        self.limits.lock().unwrap().push(limit);
        let reads = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        // Fail before a regression can allocate an exponentially large tree.
        assert!(
            reads <= self.max_reads,
            "too many tuple-group reads: {reads}"
        );
        Ok(self
            .tuples
            .iter()
            .filter(|t| {
                t.namespace == namespace
                    && t.object_id == object_id
                    && relation.is_none_or(|r| t.relation == r)
            })
            .take(limit)
            .cloned()
            .collect())
    }

    async fn list_relationship_tuples_by_subject(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> QidResult<Vec<RelationshipTuple>> {
        unreachable!("expansion reads by tuple group")
    }
}

mod budget;
mod cycles;
mod errors;
mod expand;
mod membership;
mod ownership;
mod structural;
mod tenant;
