# SCIM interop test-only dependency/license closure

The Python client stack is isolated in Linux CI and never becomes a qid runtime
dependency. It drives the ignored `pinned_scim2_tester_users_groups_smoke`
fixture only.

## Direct pins

| Package | Version | Declared license | Purpose |
| --- | --- | --- | --- |
| `scim2-tester` | `0.6.6` | Apache-2.0 | Generic RFC 7643/7644 server checks. |
| `scim2-client` | `0.14.1` | Apache-2.0 | SCIM client API used by the tester. |
| `scim2-models` | `0.12.7` | Apache-2.0 | Client model/serialization dependency. |
| `httpx2` | `2.12.0` | BSD-3-Clause | Synchronous HTTP engine for loopback requests. |

The pinned versions and license declarations were checked in their upstream
project metadata. Transitive packages are not frozen in source; each CI install
resolves them under upstream-declared ranges. Its artifact records `pip freeze`
and installed metadata for every distribution in the isolated virtualenv,
including declared license fields, classifiers/files, project URLs, and
requirements (missing metadata remains visible as empty fields). The artifact
`scim-interop-closure-<run_id>-<run_attempt>` is retained for 90 days and is
run-specific evidence, not a reproducibility lock.

## Fixture API and scope

`run.py` uses the documented `scim2_tester.check_server` API through
`scim2_client.engines.httpx2.SyncSCIMClient`, with fixed seed `20261206`,
`resource_types=["User", "Group"]`, and `include_tags={"discovery", "crud"}`.
Every selected `Outcome.FAILED` result fails the test, and at least one
`Outcome.PASSED` `crud` check is required for each of `User` and `Group`;
results and warnings are printed, with no expected-failure whitelist.

The test hosts the `qid-scim` routes with a test-provided realm context; it does
not exercise qidd Bearer-token authentication or sender-constrained resource
checks. Storage is disposable and file-backed. The fixture makes no claim about
Device reverse groups, EndpointApp, auxiliary filters/sorting, PostgreSQL SCIM,
or full SCIM conformance.

## Verification status

The exact external tester run remains unverified in the sandbox because Python
package installation and dependency resolution are unavailable there. CI must
run the new fixture and its closure artifact must be reviewed before the
interoperability work item is complete; `docs/standards.md` continues to make no
SCIM conformance claim.
