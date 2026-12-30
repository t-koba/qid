# Development

Development should follow the product model documented in [README.md](README.md) and [architecture.md](architecture.md): qid is an identity and control plane with protocol, lifecycle, policy, governance, and operations domains.

## Workspace Ownership

- Put shared config, runtime plan, domain models, and cross-field validation in `qid-core`.
- Put PEP decision, signed assertion, and authenticated captive-portal session binding in `qid-proxy`; the network enforcement point owns RFC 8908 status.
- Put protocol-specific behavior in the corresponding protocol crate, such as `qid-oauth`, `qid-oidc`, `qid-saml`, `qid-scim`, or `qid-federation`.
- Put lifecycle, governance, risk, resource, and operations behavior in their domain crates.
- Treat PEP request body values as assertions to validate, not as authentication truth.
- Use canonical config and API shapes. Do not add internal legacy aliases or compatibility shims for pre-stable qid forms.
- Add profile validation and diagnostics together when a profile gains a required obligation.
- Update docs and config samples when route surfaces, profile obligations, or security boundaries change.

## Prerequisites

- Rust toolchain compatible with workspace `rust-version = "1.96"`.
- Cargo.
- Optional: `cargo-deny`, `cargo-audit`, `cargo-llvm-cov`, `cargo-fuzz`.
- Optional: qpx checkout/binary for the sister-product smoke in `examples/qpx-e2e/run.sh`.

## Build

```sh
cargo build --workspace --locked
cargo build --bin qidd --locked
cargo build --bin qidc --locked
```

## Supported Build Matrix

CI follows the qpx target policy with Rust 1.96.

Build/test/clippy runs on these host runners:

| Host runner | Coverage |
| --- | --- |
| `ubuntu-latest` | Linux x86_64 |
| `ubuntu-24.04-arm` | Linux aarch64 |
| `windows-2022` | Windows x86_64 |
| `macos-14` | macOS aarch64 |

Release target preflight builds these targets:

| Rust target | Runner |
| --- | --- |
| `x86_64-unknown-linux-musl` | `ubuntu-latest` with `cross` |
| `aarch64-unknown-linux-musl` | `ubuntu-latest` with `cross` |
| `aarch64-apple-darwin` | `macos-14` |
| `x86_64-pc-windows-msvc` | `windows-2022` |

Linux musl release targets should use `cross`; local macOS cross-compilation is
not a replacement for CI because native C dependencies require the target
platform's compiler, SDK, and system headers.

## GitHub Workflows

| Workflow | Purpose |
| --- | --- |
| `ci.yml` | Fast quality gates: format, clippy, docs, structure, report-only source-size measurements, and a lint that rejects blocking reqwest clients. |
| `test.yml` | Workspace build/test matrix, all-features tests, config sample validation, sister-PEP smoke, fuzz smoke on pushes and pull requests, and coverage. |
| `ci-job-timings.yml` | Completed same-repository CI/Test run-attempt job durations, Markdown summary, and CSV artifact. |
| `security.yml` | Sensitive artifact checks, cargo-deny, cargo-audit, package metadata checks, crate packaging, and SBOM. |
| `release.yml` | Release preflight, qpx-aligned release target builds, binary archives, crate tarballs, SBOM, and tag-based GitHub Releases. |

`release.yml` creates GitHub Releases only for `v*` tags. Manual dispatch runs
the same release checks and uploads artifacts without publishing a GitHub
Release.

`ci.yml`, `test.yml` and `security.yml` share one concurrency group per
workflow and ref with `cancel-in-progress: false`: one run of each proceeds at a
time on a branch, a request made meanwhile waits, and a newer request replaces
the waiting one, so commits made during a run are checked together by the next
run. Release tags, other branches and pull requests form separate groups.

`ci-job-timings.yml` reports observed runner-wall seconds and job-minutes from
Jobs API start/end timestamps, not billing or workflow elapsed time. Its report
job has a configurable five-minute timeout. It shows
timestamp coverage and excludes unavailable durations from the sum. CSV artifacts
use the repository's default retention. The read-only reporter never checks out
upstream code: it anonymously downloads its script from its own trusted workflow
SHA, so this workflow requires a public repository and deployment on the default
branch. Fork-headed runs are excluded. API failures or incomplete pagination fail
the report rather than presenting a complete total; there is no automatic retry.

Each native `test.yml` matrix job uploads a run-attempt-unique `test-binary-timings-<OS/architecture>-<run-id>-<attempt>`
with a compact CSV from that job's existing test run (no rerun). Rows contain the
executable basename, libtest duration in seconds, result and aggregate counts;
no raw logs, source paths or test names are uploaded. These are binary test times,
not compilation, process startup, doc-test or job durations. Failed libtest
summaries are included; missing/malformed summaries (including an aborted binary)
fail the reporter instead of producing incomplete evidence. Capture and reporting
run in the same test step; Cargo failures remain failures, and its captured output is
removed after reporting. CSV artifacts use the repository's default retention.

The Windows `build-test` job also uploads one
`windows-build-test-phases-<run-id>-<attempt>` JSON artifact from those same
commands. `build_cargo_finished_seconds` comes from the successful build's Cargo
`Finished` line. `build_command_wall_seconds` times the build and its `tee`
capture. `test_command_wall_seconds` measures the serial Cargo test command and its
`tee` capture, not the subsequent CSV report, Actions step startup or exit trap.
The shell reports wall times to millisecond precision.
`test_binary_sum_seconds` and `test_binary_count` aggregate the durations and
rows in the same job's test-binary CSV; they exclude doc tests and do not measure
test compilation or process startup. The sum is not the test command wall time.

Missing or unusable measurements are `null`, including a skipped command or an
unavailable CSV. Runner setup and cleanup are always `null`; no phase is inferred
from job totals. A failed Cargo or `tee` status stays a failure. The JSON contains
only timings and counts, never raw logs, paths or names. The temporary build log
is removed at step exit. Artifact uploads and other runner overhead are not
measured, and an interrupted run may not reach the upload.

Reporter tests (stdlib only):

```sh
python3 -m unittest discover -s scripts -p 'test_report_*timings.py'
```

## Test

```sh
cargo test --workspace --locked -- --test-threads=1
```

Targeted examples:

```sh
cargo test -p qid-oauth --test token_flows --locked -- --test-threads=1
cargo test -p qid-oauth-token-tests --locked -- --test-threads=1
cargo test -p qid-scim --locked -- --test-threads=1
cargo test -p qid-saml --locked -- --test-threads=1
cargo test -p qid-storage --test sql_repository --locked -- --test-threads=1
```

### SCIM interop smoke (scim2-tester 0.6.6; User and Group)

The ignored `qid-scim/tests/scim_interop.rs` fixture serves real `qid-scim`
routes on an ephemeral loopback port with a disposable file-backed store and
runs the pinned Python client from `qid-scim/tests/scim_interop/run.py`.
`qid-scim/tests/scim_interop/CLOSURE.md` is the single source for the smoke
gate, fixture boundaries, dependency/license inventory, and current exact-SHA
CI evidence; do not infer general SCIM conformance from this fixture.

Run the standard-library result-accounting tests, then the smoke, with Python
3.12:

```sh
python3 -m unittest discover -s qid-scim/tests/scim_interop -p 'test_*.py'
python3 -m venv /tmp/qid-scim-interop-venv
/tmp/qid-scim-interop-venv/bin/python -m pip install \
  --constraint qid-scim/tests/scim_interop/requirements.lock \
  -r qid-scim/tests/scim_interop/requirements.txt
bash ./scripts/check-rust-test-selection.sh pinned_scim2_tester_users_groups_smoke \
  -p qid-scim --locked --offline --test scim_interop pinned_scim2_tester_users_groups_smoke
QID_PYTHON=/tmp/qid-scim-interop-venv/bin/python \
  cargo test -p qid-scim --locked --offline --test scim_interop \
  pinned_scim2_tester_users_groups_smoke -- --ignored --exact --nocapture
```

`QID_PYTHON` overrides the `python3` used to launch the runner. For a manual
run against a fixture server, pass the base URL directly:

```sh
QID_SCIM_BASE_URL=http://127.0.0.1:<port>/scim/v2 python3 qid-scim/tests/scim_interop/run.py
```

## Formatting, Linting, Docs

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo doc --workspace --locked --no-deps
```

## Repository Gates

`xtask` defines several gate suites.

```sh
cargo run -p xtask -- gate baseline --dry-run
cargo run -p xtask -- gate baseline
cargo run -p xtask -- gate conformance
cargo run -p xtask -- gate assurance
cargo run -p xtask -- gate preflight
cargo run -p xtask -- gate release
cargo run -p xtask -- gate docs-routes
```

Gate coverage:

| Suite | Includes |
| --- | --- |
| `baseline` | fmt, clippy, workspace tests, docs, cargo-deny, cargo-audit, structure, source-size (report only), docs-routes. |
| `conformance` | OAuth/OIDC, FAPI token flow, SAML interop, SCIM protocol, WebAuthn ceremony, qpx end-to-end. |
| `assurance` | JWT/JWK parser, SAML XML and SCIM filter hardening, policy property, token rotation and tenant isolation properties, migration rollback, chaos checks. |
| `preflight` | JWT/JWK, SAML XML, SCIM filter and policy parser fuzz smokes, sanitizer smoke, PEP decision performance regression, release preflight. |
| `release` | baseline + conformance + assurance + preflight. |
| `docs-routes` | Documentation route drift check only. |

Structure validation and source-size measurement can be run separately:

```sh
cargo run -p xtask -- structure
cargo run -p xtask -- source-size
```

`source-size` reports per-crate and total Rust source and test line counts as
evidence, without thresholds or PASS/FAIL status. Line counts never fail a change,
test, or CI run, and no cap metadata is required. Measurement, I/O, or metadata
errors still exit nonzero.

Rust files under `tests/`, standalone test files (named `test.rs`, `tests.rs`,
`test_*.rs`, `*_test.rs`, or `*_tests.rs`), and source in workspace packages whose
name ends in `-tests` are reported as test lines. Other Rust files are counted as
product source, including mixed files containing inline `#[cfg(test)]` modules;
the measurement does not parse Rust syntax to split them. Counts include blank
and comment lines. Non-Rust files and files under `target/` are excluded.

## Coverage

Install prerequisites:

```sh
cargo install cargo-llvm-cov
rustup component add llvm-tools-preview
# python3 is also required: scripts/coverage.sh parses and validates the report with it.
```

Run coverage:

```sh
scripts/coverage.sh
cargo run -p xtask -- coverage --min-pct 50.0
```

`scripts/coverage.sh` is a blocking gate: a `cargo-llvm-cov` failure, an invalid `MIN_LINE_COVERAGE` threshold, a malformed coverage report, or line coverage below the threshold all exit nonzero with a `FAIL` message. `MIN_LINE_COVERAGE` must be a finite decimal in `[0, 100]`; the report must contain nonnegative integer line `count`/`covered` values with `covered <= count`. The gate compares the unrounded coverage ratio against the threshold and displays the percentage rounded to two decimals.

## Fuzzing

See [../fuzz/README.md](../fuzz/README.md).

Install:

```sh
cargo install cargo-fuzz
```

Examples (each runs for a bounded 60 seconds):

```sh
cargo fuzz list
cargo fuzz run jwt -- -max_total_time=60
cargo fuzz run scim_filter -- -max_total_time=60
cargo fuzz run saml_xml -- -max_total_time=60
cargo fuzz run policy -- -max_total_time=60
cargo fuzz run radius -- -max_total_time=60
cargo fuzz run tacacs -- -max_total_time=60
cargo fuzz run eap -- -max_total_time=60
cargo fuzz run tls13_record -- -max_total_time=60
cargo fuzz run tls12_client_hello -- -max_total_time=60
cargo fuzz run tls12_record_protection -- -max_total_time=60
```

## Config Samples

Validate the representative config and every use-case sample:

```sh
scripts/check-config-samples.sh
```

Use-case docs:

- [../config/README.md](../config/README.md)
- [../config/qid.example.yaml](../config/qid.example.yaml)
- `config/usecases/01-getting-started/local-dev.yaml`
- `config/usecases/99-test-fixtures/minimal-e2e.yaml`

## Local Development Flow

Generate local fixtures:

```sh
cargo run --bin qid-dev -- dev-init --output target/qid-dev --force
```

Validate:

```sh
cargo run --bin qidc -- --config target/qid-dev/qid.yaml check
```

Seed users:

```sh
cargo run --bin qid-dev -- seed-users --config target/qid-dev/qid.yaml --input target/qid-dev/users.seed.json
```

Run daemon:

```sh
cargo run --bin qidd -- --config target/qid-dev/qid.yaml
```

Inspect:

```sh
curl -fsS http://127.0.0.1:8443/health
curl -fsS http://127.0.0.1:8443/jwks
curl -fsS http://127.0.0.1:8443/realms/dev/.well-known/openid-configuration
```

Log in through the authorization code flow. Register a client with a redirect
URI first; file storage admits one process, so run this while qidd is stopped.
The generated dev realm configures a resource server, so token requests name
one:

```sh
cargo run --bin qidc -- --config target/qid-dev/qid.yaml client create \
  --realm dev --client-id login-demo --secret login-demo-secret \
  --redirect-uri http://127.0.0.1:9999/callback --client-type confidential

# Password login for a seeded user (the password is in users.seed.json). The
# CSRF check compares Origin with the host actually served and the public
# scheme, not with server.public_base_url.
curl -c /tmp/qid.jar -H 'content-type: application/json' \
  -H 'origin: https://127.0.0.1:8443' \
  -d '{"email":"alice@example.com","password":"<seed password>"}' \
  http://127.0.0.1:8443/api/v1/dev/auth/password

# Authorize with PKCE; the printed redirect URL carries the code.
verifier=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
curl -b /tmp/qid.jar -G -o /dev/null -w '%{redirect_url}\n' \
  --data-urlencode client_id=login-demo \
  --data-urlencode redirect_uri=http://127.0.0.1:9999/callback \
  --data-urlencode response_type=code \
  --data-urlencode scope=api \
  --data-urlencode resource=urn:qid:pep:qpx:edge/dev-egress \
  --data-urlencode code_challenge="$challenge" \
  --data-urlencode code_challenge_method=S256 \
  http://127.0.0.1:8443/oauth2/authorize

# Exchange the code; the client authenticates with client_secret_basic.
curl -u login-demo:login-demo-secret \
  -H 'content-type: application/x-www-form-urlencoded' \
  -d grant_type=authorization_code -d code=<code> \
  -d redirect_uri=http://127.0.0.1:9999/callback \
  -d code_verifier="$verifier" \
  -d resource=urn:qid:pep:qpx:edge/dev-egress \
  http://127.0.0.1:8443/oauth2/token
```

The dev resource server lists only the `api` scope. A request that also asks
for `openid` (to receive an ID token) needs `openid` added to that server's
`scopes` in the generated `qid.yaml`.

## Sister-Product Smoke

```sh
bash examples/qpx-e2e/run.sh
```

The script requires a compatible `qpxd`, starts `qidd`, creates a user/session through `qidc`, requests a client credentials token, fetches a PEP assertion, and exercises fail-closed JWT validation, AuthZEN authorization, and RFC 7662 introspection through qpx. By default it uses `../qpx/target/debug/qpxd`; set `QPXD_BIN` when the binary is elsewhere.

Environment variables:

- `QID_QPX_E2E_TMP_DIR`
- `QID_QPX_E2E_KEEP_TMP`
- `QPXD_BIN`

## Adding a Crate or Route

When adding a new crate:

1. Add it to workspace `members`.
2. Add a `src/lib.rs` or `src/main.rs`.
3. Prefer `qid-core` models/config and `qid-storage` traits over duplicating domain state.
4. Keep integration examples in `examples/` or `config/usecases/`.
5. Run `cargo run -p xtask -- structure`.
6. Run `cargo run -p xtask -- source-size`.

When adding a new HTTP route:

1. Put domain routes in the relevant protocol crate.
2. Merge routes in `qidd` only when profile/config says the surface should exist.
3. Add tests around authz, config gating, fail-closed behavior, and diagnostics.
4. Update [http-api.md](http-api.md).
5. Update config samples if the route requires new config.

## Independent RFC 9701 Introspection Verifier

The Linux test workflow runs qid's RFC 9701 response through a test-only
resource-server verifier using PyJWT 2.10.1 and cryptography 46.0.3. These pinned
Python packages are not runtime dependencies. The ignored Rust fixture sends
active and inactive responses through the actual introspection handler, then
checks the JWS signature, `typ`, issuer, exact audience, and nested response
with PyJWT; it also rejects wrong issuer/audience values. To run it locally:

```bash
python3 -m pip install -r ci/rfc9701-introspection/requirements.txt
cargo test -p qid-oauth --locked --test token_flows \
  rfc9701_pinned_pyjwt_resource_server -- --ignored --exact --nocapture
```

The fixture provides bounded interoperability evidence only when it passes on
an exact published head; it does not establish complete RFC 9701 conformance.

## Independent RADIUS UDP Client

The Linux `all-features` CI job uses **pyrad 2.6.0** (BSD-3-Clause) as a
Python test-only dependency. To run the same ignored test with Python 3.10+
(CI uses 3.12), run these commands in an activated virtual environment:

```bash
python3 -m pip install -r qid-network/tests/radius/requirements.txt
cargo test -p qid-network --locked --test radius_pyrad independent_pyrad_client -- --ignored --exact --nocapture
```

The fixture uses ephemeral loopback UDP sockets to exercise the `qid-network`
handlers. It checks non-EAP username Access-Accept, Access-Reject, and
Access-Challenge replies, independently verifies that each has exactly one
first-position Message-Authenticator with Python's standard HMAC-MD5, and
checks that a request without Message-Authenticator gets no reply. It also
checks Accounting-Response without Message-Authenticator and no reply to an
Accounting-Request carrying it. CoA and Disconnect requests with and without
Message-Authenticator receive authenticated NAKs with Error-Cause 406; the
fixture also checks required Proxy-State and CoA State echoes. pyrad verifies
response identifiers and authenticators. This tests packet handling, not
generic NAS interoperability, EAP methods, or end-to-end dynamic authorization.

## Independent RADIUS EAP-TLS OCSP Peer

The Linux `all-features` CI job builds the test-only `eapol_test` target from
[the official wpa_supplicant 2.12 release](https://w1.fi/releases/wpa_supplicant-2.12.tar.gz).
The shared `ci/eapol-test.sh` builder checks SHA-256
`08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6` before extracting.
It uses an unmodified source tree with `CONFIG_DRIVER_NONE=y`, `CONFIG_EAP_TLS=y`,
`CONFIG_EAPOL_TEST=y`, and `CONFIG_TLS=openssl` (with OpenSSL's OCSP support).
The build exempts only hostap 2.12's upstream `discarded-qualifiers` warnings from
`-Werror`; other warnings remain fatal. No wireless driver, hostapd, or privileged
port is needed. With a C toolchain,
Make, curl, and OpenSSL development headers installed on Linux, run:

```bash
bash ci/eap-tls-ocsp/test.sh
# Offline source input: pass the already downloaded official archive (same hash check).
bash ci/eap-tls-ocsp/test.sh /path/to/wpa_supplicant-2.12.tar.gz
```

The ignored test runs the pinned hostap 2.12 `eapol_test` with `ocsp=2` and
`phase1="tls_disable_tlsv1_3=1"` (TLS 1.2 only) against qidd's production RADIUS
UDP authentication-listener startup path on an ephemeral loopback port. Its
positive case loads the configured, required server staple through qid's normal
loader, uses an explicit client-leaf fingerprint mapping, and requires
`eapol_test` to report `SUCCESS`. The response-loss case uses the same pinned
peer and PKI with a test-only Rustls server and UDP relay: it drops one final
Access-Accept, requires the peer to retransmit the exact Access-Request, checks
that qidd replays the byte-identical Access-Accept, and requires both EAP
success and `MPPE keys OK: 1 mismatch: 0`. This check is limited to the tested peer's
response-loss recovery and key match, not generic NAS behavior. Fixture-control
and negative cases use the same peer configuration and PKI but inject exact
staple bytes into a test-only Rustls server configuration so qid's loader
cannot preempt peer validation. The peer must accept the fresh fixture and emit
a local fatal certificate-status TLS alert for each missing, malformed-DER, and
expired staple; an Access-Reject or timeout alone does not qualify. The fresh
and expired responses have matching issuer signatures and `Good` statuses,
with the expired response's `nextUpdate` already in the past.

A passing run covers hostap 2.12 `eapol_test`, `ocsp=2`, and the qidd UDP
EAP-TLS authentication path for TLS 1.2 only, including the single injected
Access-Accept loss and the peer-observed exact replay/key comparison. It does
not cover full daemon startup, TLS 1.3 peer OCSP, generic NAS or Wi-Fi
interoperability, client-certificate revocation (the fixture explicitly
disables CRL checks), or network OCSP fetching. The script removes its
downloaded source and helper binaries; none are shipped.

## Independent RadSec EAP-TLS Peers

In the Linux `all-features` CI job, `ci/radsec-peer/test.sh` builds the
[radsecproxy 1.9.3 release archive](https://github.com/radsecproxy/radsecproxy/releases/download/1.9.3/radsecproxy-1.9.3.tar.gz)
(SHA-256 `5120ef132ffa84072b34670026ac22e2f2774382d21fe7d684be6f1e8b6ae022`)
and the same pinned hostap 2.12 OpenSSL `eapol_test` described above. The
script verifies both checksums before extraction. With the Linux build
prerequisites above, plus `nettle-dev` and `pkg-config`, run:

```bash
bash ci/radsec-peer/test.sh
# Optional offline source archives (the same checksums are required):
bash ci/radsec-peer/test.sh /path/to/radsecproxy-1.9.3.tar.gz /path/to/wpa_supplicant-2.12.tar.gz
```

`eapol_test` sends RADIUS over loopback UDP to radsecproxy, which forwards it over
mutual TLS to qidd's production RadSec listener using a configured shared secret.
qidd's UDP authentication listener is disabled, with no UDP authentication bind.
The inner EAP-TLS 1.2 exchange uses a separate CA and separate client leaves.
The test explicitly disables client-CRL checking and makes server OCSP optional;
server-staple validation is covered separately by the pinned hostap test above,
while CRL checking is not exercised here.
It requires multiple Access-Challenge replies and then Access-Accept with
successful EAP for the mapped leaf, or Access-Reject for the CA-trusted unmapped
leaf claiming the same EAP identity. With the mapped leaf restored but a
CA-trusted unpinned **outer** proxy leaf, the test requires qidd's post-handshake
pin-denial event and no RADIUS response. A timeout alone does not qualify.

A passing run covers only these exact peer versions, this transport and secret
configuration, and this EAP-TLS setup. It does not establish generic RadSec, NAS,
or Wi-Fi interoperability, or cover accounting, CoA, or revocation. Neither peer
is shipped or required at runtime.

## Independent RADIUS/1.1 Peer

In the Linux `radius-v11-peer` CI job, `ci/radius-v11-peer/test.sh` builds the
[FreeRADIUS 3.2.11 release](https://freeradius.org/ftp/pub/freeradius/freeradius-server-3.2.11.tar.gz)
(SHA-256 `6cc6be535ca33ad13080b7d4114b75f810a946f11ae0788f54557a271066b114`)
with `--with-radiusv11` (verified via `WITH_RADIUSV11`) and the same pinned
hostap 2.12 OpenSSL `eapol_test` described above. The script verifies both
checksums before extraction. With the Linux build prerequisites above, plus
`libtalloc-dev`, `libpcre3-dev`, `nettle-dev`, and `pkg-config`, run:

```bash
bash ci/radius-v11-peer/test.sh
# Optional offline source archives (the same checksums are required):
bash ci/radius-v11-peer/test.sh /path/to/freeradius-server-3.2.11.tar.gz /path/to/wpa_supplicant-2.12.tar.gz
```

`eapol_test` sends RADIUS over loopback UDP to the pinned `radiusd`, which
proxies it over mutual TLS 1.3 with ALPN `radius/1.1` to qidd's production
RADIUS/TLS listener in the `radius_v11` profile with no shared secret. The
outer TLS client leaf is explicitly pinned and independent of the inner
EAP-TLS user leaves. qidd's UDP authentication listener is disabled.
The successful `home_server` uses FreeRADIUS's TCP-plus-TLS transport and
requires `radiusv1_1 = require` inside its `tls` block, with TLS 1.3. In this
pinned FreeRADIUS 3.2.11 build, the first proxy request is encoded before TLS
handshake/ALPN completes: it constructs Proxy-State from the legacy one-byte
request ID, then rejects qid's echoed value against the negotiated Token. The
test asserts this exact cold-start mismatch, then uses the established
connection for the mapped Access-Accept with `MPPE keys OK: 1 mismatch: 0`
and the CA-trusted unmapped Access-Reject. This does not prove that the first
request succeeds on a cold connection. Two failure `home_server` variants
(without RADIUS/1.1 ALPN, and with TLS 1.2) must fail within the bounded peer
timeout and be explicitly refused by qidd before a successful RADIUS response;
FreeRADIUS may surface those failures as a reject or as no response.

A passing run covers only these exact peer versions, the established
connection using this transport without a shared secret, and this EAP-TLS
setup. It does not establish cold-start or generic RADIUS/1.1, NAS, or Wi-Fi
interoperability, or cover accounting, CoA, or revocation. Neither peer is
shipped or required at runtime.

## Independent pyrad2 RADIUS/1.1 Client

The Linux `radius-v11-pyrad2-peer` CI job installs pyrad2 3.2 from the pinned
upstream commit `074d1817c4f4a003600cfe6882b17a2861bfb708` (BSD-3-Clause;
Python 3.12+) using
`ci/radius-v11-pyrad2/requirements.txt`. Run it locally with Python 3.12 after
installing that test-only requirement:

```bash
python3 -m pip install -r ci/radius-v11-pyrad2/requirements.txt
bash ci/radius-v11-pyrad2/test.sh
```

The ignored peer uses pyrad2's strict `radius_versions=(V1_1,)` client against
qidd's production RADIUS/TLS listener with TLS 1.3, ALPN `radius/1.1`, a pinned
outer client leaf, and no server-side shared secret (pyrad2's required client
`secret` argument is an unused placeholder in this profile). On a fresh stream it
checks a mapped Access-Accept, an identical same-Token request sent twice on the
open stream, an unmapped Access-Reject, Token matching/advancement, Proxy-State
echo, and the RADIUS/1.1 header and no-Message-Authenticator wire rules. The
resend does not simulate response loss or prove duplicate-cache behavior. This is
evidence for this exact pinned client and Access-Request flow only; it does not
establish EAP, replay-cache, RadSec, or generic NAS interoperability. pyrad2
remains test tooling and is not a runtime dependency.

## Independent Bouncy Castle TLS Client

`qid-tls/tests/bctls_v2_interop.rs` drives `ci/bctls/V2Client.java` through
`ServerHandshake` over line-oriented hex records on stdin/stdout; no socket or
listener is involved. The Java client uses Bouncy Castle's low-level TLS API
(`bctls`, `bcprov`, `bcutil`) under its permissive Bouncy Castle licence.
The `all-features` CI job pins jar version 1.84, compiles the client, and runs
the ignored test with `QID_BCTLS_JARS` and `QID_BCTLS_CLASSES`; `JAVA` may
override the runtime command. The ignored test fails rather than skips when
those variables are absent, so a green CI run is real evidence. This is the
independent-client evidence for RFC 6961 multi-response stapling; local
`cargo test` only compiles it.

## Generated Artifacts

Do not treat `target/`, `mutants.out/`, local `qid-state/`, generated databases, or logs as source documentation. They can be large, environment-specific, and sensitive.
