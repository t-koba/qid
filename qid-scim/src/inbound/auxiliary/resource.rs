use axum::{http::StatusCode, response::Response};
use qid_core::{config::QidConfig, error::QidResult, tenant::RealmId};
use qid_storage::{
    Repository, ScimDeleteCondition, ScimDeleteOutcome, ScimMutationResult, ScimMutator,
    ScimResource,
};
use serde_json::Value;

use super::super::custom::Projection;
use crate::inbound::write::WriteResult;
use crate::response::{resource_location, resource_response};

#[axum::async_trait]
pub(crate) trait AuxiliaryResource: Clone + PartialEq + Send + Sync + 'static {
    const COLLECTION: &'static str;
    const SCHEMA: &'static str;
    const RESOURCE_TYPE: &'static str;
    fn from_resource(resource: ScimResource) -> Option<Self>;
    fn id(&self) -> &str;
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>>;
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)>;
    fn selection(query: Option<&str>) -> QidResult<Projection> {
        Projection::auxiliary(query, Self::SCHEMA, |_| true)
    }

    fn write_response(
        &self,
        status: StatusCode,
        location: &str,
        projection: Projection,
    ) -> Response {
        let (etag, value) = self.render(location);
        resource_response(
            status,
            location,
            etag,
            projection.project_auxiliary(Self::SCHEMA, value),
        )
    }

    fn projected(&self, collection: &str, projection: &Projection) -> Value {
        let location = resource_location(collection, self.id());
        projection.project_auxiliary(Self::SCHEMA, self.render(&location).1)
    }

    const ATTRIBUTES: &'static [&'static str];
    const READ_ONLY: &'static [&'static str];

    fn realm(&self) -> &str;
    fn render(&self, location: &str) -> (String, Value);
    fn replace(&mut self, body: Value) -> QidResult<()>;
    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()>;
    fn validate(&self, _: &QidConfig) -> QidResult<()> {
        Ok(())
    }
    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>>;
    fn from_create(body: Value, context_realm: Option<&str>) -> QidResult<Self>;
    async fn insert<R: Repository>(repo: &R, record: &Self) -> QidResult<()>;
    async fn remove<R: Repository>(repo: &R, id: &str, realm: Option<&str>) -> QidResult<bool>;
    async fn remove_if<R: Repository>(
        repo: &R,
        id: &str,
        realm: Option<&str>,
        condition: ScimDeleteCondition<'_, Self>,
    ) -> QidResult<ScimDeleteOutcome>;
}

/// Resolve the realm for a write: an authenticated context wins over the
/// request body, and an unspecified realm is the deployment default.
pub(super) fn realm_or_default(context_realm: Option<&str>, supplied: Option<&str>) -> String {
    context_realm
        .or(supplied)
        .map(str::to_owned)
        .unwrap_or_else(super::super::default_realm)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Add,
    Replace,
    Remove,
}

pub(super) const COMMON_READ_ONLY: &[&str] = &["id", "meta", "schemas", "realm"];
