#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(test)]
#[path = "../../qid-admin/tests/support/sqlite_fixture.rs"]
mod sqlite_fixture;

#[cfg(test)]
#[path = "lib/tests.rs"]
mod tests;
