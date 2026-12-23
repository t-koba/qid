#![cfg(test)]

#[path = "scim_users/support.rs"]
mod support;

#[path = "scim_users/auxiliary/mod.rs"]
mod auxiliary;

#[path = "scim_users/bulk/mod.rs"]
mod bulk;

#[path = "scim_users/custom_schema/mod.rs"]
mod custom_schema;

#[path = "scim_users/discovery/mod.rs"]
mod discovery;

#[path = "scim_users/group/mod.rs"]
mod group;

#[path = "scim_users/patch/mod.rs"]
mod patch;

#[path = "scim_users/query/mod.rs"]
mod query;

#[path = "scim_users/user/mod.rs"]
mod user;
