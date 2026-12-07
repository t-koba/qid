# SCIM interop test-only dependency/license closure

The Python client stack is isolated in Linux CI and never becomes a qid runtime
dependency. It drives the ignored `pinned_scim2_tester_users_groups_smoke`
fixture only.

## Resolved version and license inventory

`requirements.lock` is the sorted `pip freeze` closure recorded by the Test
workflow on Python 3.12 in run [47678474892](https://github.com/t-koba/qid/actions/runs/47678474892),
for published SHA `072080fb55173c0bacdc353d66b0a6f2c150e8ff`. The direct
manifest uses `scim2-tester` to drive checks, `scim2-client` and `scim2-models`
for SCIM requests/serialization, and `httpx2` for loopback HTTP; the lock pins
their full resolved client/test dependency closure. CI installs the direct
manifest under this constraint, records the resolved closure, checks that the
freeze exactly matches the lock, and runs `pip check`. The source run uploaded
`scim-interop-closure-47678474892-1`: `pip-freeze.txt` has SHA-256
`466b71810855805a94752f71971f69559721093106512ccaab5b97d132cea388` and
`distributions.json` has SHA-256
`1346df68fba61ced2a8de6f79511e5bcc22ec2c61c38e48cb8c0d419260e7aee`. The
metadata includes versions, `Requires-Dist`, project URLs, license
declarations/classifiers and license-file names; the artifact is retained for
90 days. The checked-in lock and this license inventory preserve the durable
evidence.

The lock pins package versions, not index artifact hashes. It is the resolved
Python 3.12 Linux test dependency closure, not a hash-verified binary lock.
`pip` is installed by the Python runner as the virtualenv bootstrap tool and is
recorded separately; it is not a dependency in `requirements.lock`.

| Distribution | Version | Role | Declared license | License metadata |
| --- | --- | --- | --- | --- |
| `annotated-types` | `0.8.0` | Transitive | MIT | `License-Expression`; `LICENSE` |
| `anyio` | `4.16.0` | Transitive | MIT | `License-Expression`; `LICENSE` |
| `dnspython` | `2.9.2` | Transitive | ISC | `License-Expression`; `LICENSE` |
| `email-validator` | `2.4.0` | Transitive | Unlicense | `License`/classifier; `LICENSE` |
| `h11` | `0.16.0` | Transitive | MIT | `License`/classifier; `LICENSE.txt` |
| `httpcore2` | `2.12.0` | Transitive | BSD-3-Clause | `License-Expression`/classifier; `LICENSE.md` |
| `httpx2` | `2.12.0` | Direct | BSD-3-Clause | `License-Expression`/classifier; `LICENSE.md` |
| `idna` | `3.21` | Transitive | BSD-3-Clause | `License-Expression`; `LICENSE.md` |
| `lark` | `1.3.1` | Transitive | MIT | `License`/classifier; `LICENSE` |
| `pydantic` | `2.14.4` | Transitive | MIT | `License-Expression`; `LICENSE` |
| `pydantic_core` | `2.50.5` | Transitive | MIT | `License-Expression` |
| `scim2-client` | `0.14.1` | Direct | Apache-2.0 | `License` text and Apache classifier |
| `scim2-models` | `0.12.7` | Direct | Apache-2.0 | `License-Expression`; `LICENSE` |
| `scim2-tester` | `0.6.6` | Direct | Apache-2.0 | `License` text |
| `truststore` | `0.10.5` | Transitive | MIT | `License-Expression`; `LICENSE` |
| `typing-inspection` | `0.4.5` | Transitive | MIT | `License-Expression`; `LICENSE` |
| `typing_extensions` | `4.16.0` | Transitive | PSF-2.0 | `License-Expression`; `LICENSE` |
| `pip` | `25.0.1` | Runner bootstrap | MIT | `License`/classifier; `LICENSE.txt`, `AUTHORS.txt` |

The client/test packages declare permissive licenses. The lock contains 17
client/test distributions; the separately recorded `pip` bootstrap distribution
is not part of that dependency set.

## Fixture API, gate, and scope

`run.py` uses the documented `scim2_tester.check_server` API through
`scim2_client.engines.httpx2.SyncSCIMClient`, with fixed seed `20261206`,
`resource_types=["User", "Group"]`, and `include_tags={"discovery", "crud"}`.
Before the check, it queries the published `/ResourceTypes` and `/Schemas` and
composes the client provider from only User, Group, and their referenced
schemas, including extensions. Full service-description composition across all
resource types is outside this fixture because the pinned `scim2-models`
release cannot compose qid's unrelated custom HTTPS schema IDs.

The gate requires at least one passed `crud:create`, `crud:read`,
`crud:update`, and `crud:delete` result for **each** of User and Group (eight
resource/operation pairs). Any `Outcome.FAILED` fails the test; hierarchical
operation tags count under their CRUD operation, while discovery-only passes,
skipped results, or missing pairs do not satisfy the gate. Results and warnings
are printed, with no expected-failure whitelist.

The current exact-SHA evidence is Test / SCIM Interop Smoke, run
[47805014924](https://github.com/t-koba/qid/actions/runs/47805014924), job
`146580573306`, on SHA
`8857550b1d0d67568ca429dd9528569f6946aef2`: 144 passed, 0 failed out of 155
checks, with all eight required pairs covered. Earlier smoke evidence did not
enforce every pair and is not cited as current-gate evidence.

The fixture hosts `qid-scim` routes with a test-provided realm context; it does
not exercise qidd Bearer-token authentication or sender-constrained resource
checks. Storage is disposable and file-backed. It makes no claim about Device
reverse groups, EndpointApp, auxiliary filters/sorting, PostgreSQL SCIM, or full
SCIM conformance. The dependency artifact is not an interoperability result;
interop statements must be tied to a passing smoke job on its exact published
SHA.
