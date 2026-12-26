use async_trait::async_trait;

use super::*;

pub(super) fn tuple_key(t: &RelationshipTuple) -> [&str; 6] {
    [
        &t.namespace,
        &t.object_id,
        &t.relation,
        &t.subject_namespace,
        &t.subject_id,
        &t.subject_relation,
    ]
}

#[async_trait]
impl RebacRepository for FileRepository {
    async fn create_relationship_tuple(&self, tuple: &RelationshipTuple) -> QidResult<()> {
        self.commit_change(|store| {
            let tuples = &mut store.relationship_tuples;
            reject_duplicate_id(
                tuples
                    .iter()
                    .any(|stored| tuple_key(stored) == tuple_key(tuple)),
                crate::domain::conflict::relationship_tuple,
            )?;
            tuples.push(tuple.clone());
            Ok((
                (),
                Some(|store: &mut Store, ()| {
                    store.relationship_tuples.pop();
                }),
            ))
        })
        .await
    }

    async fn delete_relationship_tuple(&self, tuple: &RelationshipTuple) -> QidResult<()> {
        self.commit_change(|store| {
            let tuples = &mut store.relationship_tuples;
            let Some(index) = tuples
                .iter()
                .position(|stored| tuple_key(stored) == tuple_key(tuple))
            else {
                return Ok(((), None));
            };
            let removed = tuples.remove(index);
            Ok((
                (),
                Some(move |store: &mut Store, ()| store.relationship_tuples.insert(index, removed)),
            ))
        })
        .await
    }

    async fn list_relationship_tuples_bounded(
        &self,
        namespace: &str,
        object_id: &str,
        relation: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<RelationshipTuple>> {
        let store = self.store.read().await;
        let mut tuples: Vec<_> = store
            .relationship_tuples
            .iter()
            .filter(|t| t.namespace == namespace && t.object_id == object_id)
            .filter(|t| relation.is_none_or(|rel| t.relation == rel))
            .take(limit)
            .cloned()
            .collect();
        tuples.sort_by_key(|tuple| tuple.created_at_epoch_seconds);
        Ok(tuples)
    }

    async fn list_relationship_tuples_by_subject(
        &self,
        namespace: &str,
        object_id: &str,
        relation: &str,
        subject_namespace: &str,
        subject_id: &str,
        subject_relation: Option<&str>,
    ) -> QidResult<Vec<RelationshipTuple>> {
        let store = self.store.read().await;
        let mut tuples: Vec<_> = store
            .relationship_tuples
            .iter()
            .filter(|t| {
                t.namespace == namespace
                    && t.object_id == object_id
                    && t.relation == relation
                    && t.subject_namespace == subject_namespace
                    && t.subject_id == subject_id
            })
            .filter(|t| subject_relation.is_none_or(|sub_rel| t.subject_relation == sub_rel))
            .cloned()
            .collect();
        tuples.sort_by_key(|tuple| tuple.created_at_epoch_seconds);
        Ok(tuples)
    }
}
