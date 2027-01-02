# Operations

This guide focuses on running `qidd` and companion tools safely. Operationally, qid is the identity and control plane: it owns identity data, sessions, tokens, lifecycle, policy decisions, audit, and profile gates. Proxies, gateways, service meshes, and PEPs remain separate data planes.

OAuth authorization codes and pushed authorization requests default to 300 seconds. Device authorization codes default to 1800 seconds. Operators upgrading from older configurations that relied on longer implicit lifetimes should set the realm `protocols.oauth.tokens.*_ttl_seconds` values explicitly.

## Startup Checklist

Before starting `qidd`:

1. Validate the config with `qidc check`.
2. Confirm `server.listen`, `server.public_base_url`, and whether qidd or a
   trusted TLS terminator provides HTTPS; restrict plaintext backend access to
   that terminator.
3. Confirm `observability.metrics.listen` is loopback.
4. Confirm storage URL and migration readiness.
5. Confirm `qid-state/` parent directory is writable and protected.
6. Confirm profile-specific requirements, especially PEP, SCIM, SAML, FAPI, workload, network AAA, VC, or high assurance.
7. Confirm PEP registrations are enabled only for realms that should expose PEP routes.

Commands:

```sh
cargo run --bin qidc -- --config /etc/qid/qid.yaml check
cargo run --bin qidc -- --config /etc/qid/qid.yaml plan
cargo run --bin qidd -- --config /etc/qid/qid.yaml
```

## Declarative Seed Behavior

`qidd` seeds configured realms, static clients, and local policy bundles into storage.

Behavior:

- Missing configured realm: created.
- Existing realm with same issuer: accepted.
- Existing realm with different issuer: startup fails.
- Missing configured static client: created.
- Existing static client matching config: accepted.
- Existing static client differing from config: startup fails.
- Missing configured policy bundle: created.
- Existing policy bundle with matching compiled JSON and enforcement mode: accepted.
- Existing policy bundle with content or enforcement-mode drift: startup fails; use the explicit policy rollout below for an intentional change.
- Multiple configured enforcing bundles in one realm: config validation fails.
- Multiple stored active bundles in one realm: policy lookup fails closed with a
  conflict; explicitly repair stored state before relying on policy decisions.

This is deliberate. qid will not silently overwrite persisted identity objects from config drift.

For an intentional policy change, stop every `qidd` instance writing the store, edit the configured local bundle files or enforcement modes, and apply the complete bundle set for one existing realm:

```sh
cargo run --bin qidd -- --config /etc/qid/qid.yaml policy apply --realm corp
```

The operation refuses a missing realm/binding or invalid configured set. It atomically updates configured bundle records, deactivates previously active records omitted from config, and preserves inactive historical records. Changed rule documents or modes advance the bundle version; a rejected replacement leaves the stored policy set usable. The `policy_bundle.rollout` audit event, including resulting bundle identities and versions, is committed atomically with the changed policy set. The command does not hot-reload; restart all `qidd` instances after a successful apply. Do not use direct storage edits to bypass startup drift refusal.

## Storage and Migration

Refresh families require an original `refresh_expires_at` later than `issued_at`.
Before upgrading, stop writers and back up the store. Check `token_families`
(SQL or the file document's `store.token_families`) for missing, null or invalid
expiry times. Never infer deadlines from current TTL settings. If the original
expiry cannot be established, retire those grants offline: remove their linked
`access_tokens` by `family_id` and the affected families together, in one SQL
transaction or atomic file replacement. Preserve audit records. Verify the store
before restarting; affected clients must obtain new grants.

Backend selection:

- `sqlite:*` or `postgres:*`: SQL backend.
- Any other path: file-backed JSON backend.

The file store is one versioned JSON document. Read-only opens require the
current format. Writable opens also migrate format version 1 to the current
version 2: existing authorization codes receive `redemption: null`, and the
migrated document is flushed before writes proceed. Unversioned and unsupported
versions are refused. A code already spent in version 1 has no recorded token
target, so a later replay cannot revoke tokens from that earlier redemption.
New successful redemptions link their code to the refresh family or standalone
CIMD access-token record; valid replay revokes those stored records, but cannot
recall an ID token or a JWT already accepted by an offline validator. On Unix,
store and replacement files are requested with owner-only mode
(`0600`); a restrictive umask may narrow it further. Run `qidd` as the dedicated
service identity that must access the store. Other platforms use the filesystem's
inherited access controls.

### File polling grants

Device and CIBA records must include `resource` and `audience` arrays (empty
for no requested targets) and `poll_interval_seconds`. Stop writers and back
up the store. On the working copy, remove incomplete entries from
`store.device_authorization_grants` and `store.backchannel_authentication_grants`
and restart those flows rather than guessing their targets or timing.

### VC status slots

Stop writers and back up the store before upgrading. Every credential status
needs a unique nonnegative `status_list_index` per issuer. Never renumber an
assigned slot: a signed credential can refer to it. Resolve conflicts against
issuance records before proceeding; if assignments cannot be recovered, do
not serve that list. SQL migration `20261226000004` assigns missing slots
and refuses collisions.

For File, on a protected working copy after any document conversion below,
group `store.vc_credential_statuses` values by `issuer`. For each issuer,
assign missing or null indices in ascending `(issued_at, credential_id)`
order starting one above the largest existing index, or zero if none.
Use integer JSON numbers through `9223372036854775807`; stop on exhaustion.
Preserve revocations and all other fields. Verify the copy opens before
replacing the original. This does not change any signed credential or its
status URI.

### One-time file-store upgrade

For an unversioned file created by an earlier qid, convert it offline before
starting the current daemon. This is not a runtime migration. The pinned
`qid-file-store-migrate` tool at revision
`76767aaa1b1f47037aadbc2a04e865b690697153` is the last revision that contains
that converter; a converted sample was verified to open with the current file
backend. It accepts only an unversioned legacy store. It does not convert a
versioned store with an unsupported format version.

Stop `qidd` and every other writer first. Keep the previous binary and
configuration available for rollback. Make a protected, untouched backup of the
original store and a separate working copy. Apply any applicable
file-store prerequisites below to the working copy, not the backup. Treat every
copy as sensitive identity data. For example, on Unix:

```sh
umask 077
test ! -e /path/to/qid-before-upgrade.json
test ! -e /path/to/qid-working.json
cp /path/to/qid.json /path/to/qid-before-upgrade.json
cp /path/to/qid-before-upgrade.json /path/to/qid-working.json
```

From a full qid Git checkout that contains the pinned commit, build the
converter in a detached worktree and write to a new path that does not already
exist:

```sh
git worktree add --detach /tmp/qid-file-store-converter 76767aaa1b1f47037aadbc2a04e865b690697153
cargo run --locked --manifest-path /tmp/qid-file-store-converter/qid-migrate/Cargo.toml \
  --bin qid-file-store-migrate -- \
  --input /path/to/qid-working.json --output /path/to/qid-current.json
git worktree remove /tmp/qid-file-store-converter
```

The converter leaves its input unchanged and creates a separate current-format
file after validation. It rejects duplicate keys, unknown fields, and invalid or
ambiguous records; it normalizes recognized record keys and legacy DCR counters.
It preserves AAuth agent enrollment records unchanged and does not repair or
normalize them. If a preserved enrollment fails current validation, the current
daemon refuses to open the converted store.

### Offline AAuth enrollment recovery

Run this recovery only on a separate copy of a current-version store when
`qidd` refuses to open it because stored AAuth agent enrollments fail current
validation. The current-version tool retires only those AAuth enrollment records.
It leaves its input unchanged, keeps valid enrollments and all other records
unchanged, and rejects duplicate keys, unknown fields, noncanonical data, or any
other legacy normalization. It validates the complete result with the current
runtime parser before cutover, reports only the number of retired records, and
creates a new output path that must not already exist.

From the current qid checkout, stop all writers and recover onto a new path:

```sh
cargo run --locked --manifest-path qid-migrate/Cargo.toml \
  --bin qid-file-store-retire-aauth -- \
  --input /path/to/qid-current.json --output /path/to/qid-recovered.json
```

The tool creates a new output file only after full validation, and leaves its
input unchanged. A partial write failure attempts to remove the new output file.
On Unix, converter and recovery store files are requested
with owner-only mode (`0600`); a restrictive umask may narrow it further. Run
conversion, recovery and `qidd` as the dedicated service identity that must
access the store. Other platforms use the filesystem's inherited access controls.

Retired enrollments cannot be listed, revoked, or used for authentication, and
the tool does not create revocation records. After cutover, re-enroll affected
agents through the normal AAuth enrollment flow before they authenticate. The
tool reports only a count, never identities or key material; determine which
agents are affected from the pre-upgrade backup and normal enrollment records.
Do not manually delete records, discard identity data, or bypass validation when
conversion or recovery fails: keep the original backup and resolve only the
documented prerequisite or data issue before retrying with a new output path.

Configure `storage.primary.url` to the recovered path (or to
`/path/to/qid-current.json` when no enrollment recovery is needed), and back up
that current-format file before its first write. Keep the original pre-upgrade
backup, the converted input, and a current-format backup before cutover until
the new deployment is verified. If conversion, recovery, or startup fails before
cutover, restore the old binary and configuration with the untouched original
store; the current daemon intentionally cannot open that unversioned backup.
After current qid has accepted writes, recover from a current-format backup
instead of trying to reopen newer data with an older binary. Keep the original
backup until the new deployment is verified and the normal backup policy covers
the new file.

`qidd` runs SQL migrations during repository connect. For explicit migration planning:

```sh
cargo run --bin qid-migrate -- --database-url sqlite:target/qid.db --dry-run --json
cargo run --bin qid-migrate -- --database-url sqlite:target/qid.db
```

For Postgres, set `QID_DATABASE_URL` or pass `--database-url`.

PostgreSQL applies the shared versioned migrations with SQLite-only foreign-key `PRAGMA` directives omitted and SQLite epoch-time defaults translated to PostgreSQL expressions; the schema changes and recorded source checksums remain unchanged.

Migration source files use LF on every platform to keep new checksums stable. For a database created by an older CRLF checkout, the first migration run rewrites an applied checksum recorded over the CRLF form of identical migration SQL to the canonical LF checksum; until that rewrite, the migration plan reports the row as divergent. All other divergences still fail as a version mismatch.

**Client registration upgrade.** Previously `client_registration_id` used `''` for CIMD access tokens and pre-fence records; serde defaulted a missing field to `''`. CIMD authorization codes stored the document URL. The field is now required: `null` (`None`) means CIMD document identity; a nonempty string (`Some`) is the issuing registration's internal `Client.id`, not the public `client_id`. Registered issuance is always fenced against that live registration. Deleting a registration revokes only its access tokens, not CIMD tokens sharing the public ID; the realm/client grant sweep is unchanged.

Stop writers and back up the store before installation. A missing or empty binding cannot establish issuance. Never infer it from a current registration or its absence. Retire ambiguous records before resuming service and issue fresh credentials.

- **File storage:** On a stopped backup or working copy, delete every record with a missing or empty `client_registration_id`, or set that field to explicit `null` **and** mark the record terminal: `revoked: true` for access tokens, token families and CIAM consent grants; `used: true` for authorization codes and PAR requests; `consumed: true` for device and backchannel grants. Clear verified-claims selectors on used codes and revoked families. A store that still omits it is refused at startup; do not infer a missing binding from a current registration.
- **SQL:** Run migration `20261215000003` offline. It applies these terminal markers to every `''` binding (including pre-fence rows and old CIMD access tokens) and converts it to NULL. NULL on these retired rows does not establish CIMD issuance.

Stored authorization codes require `resource`; token families and access tokens
require both `resource` and `audience`. Stop writers and use a protected backup
working copy before upgrade. Restore a missing target only from issuance records.
If the original target cannot be established, terminalize the record before
satisfying the current schema: mark codes `used: true` and clear their verified-
claims selectors; mark access tokens and token families `revoked: true` and
clear family selectors. Set each missing target field to `[]` only on these
terminal records, preserving any target fields already present. An empty list
is never a replacement target for a live credential. Restart authorization and
token issuance after conversion.

Device and CIBA grants also require `resource`, `audience`, and
`poll_interval_seconds`. If any required field is missing and cannot be
recovered exactly from issuance records, remove that incomplete grant from the
working copy; polling then finds no grant and the user must restart the flow.
SQL migrations terminalize records whose nullable target binding is missing
before writing explicit lists. These steps apply to File records that predate
the fields.

Preserve nonempty values in both stores. Historical CIMD authorization codes bound to document URLs cannot be redeemed as new CIMD codes; restart authorization.

After applying the SQL schema migrations for custom SCIM User filters, the
migrator backfills equality keys, numeric minimum/maximum keys, and exact and
canonical-caseless byte keys for custom string substring filters from stored
custom attributes in resumable batches. It does not change the stored values.
Stop older SCIM writers before upgrading, and let migration finish before
serving SCIM requests with the new code. The dry run reports schema migration
status, not backfill completion. Digits rounded by an older writer cannot be
recovered from the stored value. SQLite read-only dry runs refuse WAL-mode
files and any source with `-wal` or `-shm` sidecars: this SQLite stack may
create or update those files despite a read-only open. Run the dry run against
a consistent rollback-journal copy instead; qid does not use `immutable=1`,
which could omit live WAL changes. A read-only SQLite inspection holds its sole connection and the exclusive lock on the copy for the repository lifetime (the pool never reaps it); closing or dropping the repository (e.g. process exit) releases it, so keep writers stopped for the duration of the dry run.

Storage diagnostics are a startup safety gate. A storage audit error means qid may not have verified realm, tenant, connector, SAML, OIDC, or SaaS object references; daemon preflight treats that as an error.

One SPIFFE ID names one workload identity in a realm. A database that already holds two workload identities with the same SPIFFE ID in one realm fails the migration that adds the unique index; remove the redundant identity before migrating.

A workload identity belongs to its realm: registration binds it to that realm, and listing and deletion are scoped to that realm, so one realm's identity cannot be read or removed by another realm's request. The SPIFFE ID names the identity inside its realm, so registering that SPIFFE ID again updates the identity rather than adding a second one.

The TOTP migration `20261115000001_totp_credential_user_unique` enforces one credential per user. If legacy rows contain multiple credentials for a user, SQL migration fails without choosing, merging, deleting, or rewriting credential rows; File storage likewise returns a conflict for an ambiguous lookup. Locate affected users without reading secrets:

```sql
SELECT user_id, COUNT(*) AS credential_count
FROM credentials_totp
GROUP BY user_id
HAVING COUNT(*) > 1;
```

Treat the resulting user IDs as sensitive operational data. Use a reviewed recovery process with the account owner to resolve each ambiguity before retrying migrations; do not choose a credential by row order or timestamps, and do not export or log secret values.

### SSF stream upgrades

SQL migration `20261215000004` sets `outbound_transmission` to `0` for all
existing streams. For file storage, stop qid and back up the store before
upgrading. Old objects in the top-level `ssf_streams` map have no
`outbound_transmission` member. Add `"outbound_transmission": false` to each
object alongside `events_requested`, preserving the map keys and other fields.
Add it as `false` unless the destination was explicitly reviewed for outbound
SETs; a file store that omits it is refused at startup. For SQL, re-register
those streams with the same IDs and the flag set to `true`.

## Shared Cache

Set `ops.cache.kind` to `redis` or `valkey` for every multi-instance deployment. Redis-compatible endpoints must support Lua scripts and `SET ... KEEPTTL` (Redis 6.0+). The shared cache backs DPoP and JWT assertion replay guards, PEP decision cache entries, and the password account-plus-realm admission budgets. `kind: disabled` is only appropriate for single-process deployments.

Operational behavior:

- Password admission reserves the account counter and the realm counter together in one atomic shared-cache step; cache TTL, not replica wall clocks, defines a shared window. A login refused by either axis spends neither, keys hold only SHA-256 hashes of the account and realm material, a shared-cache failure denies the login, and a successful login refunds exactly the windows it reserved, never a newer one.
- Replay guards fail closed if the shared cache cannot atomically record a JTI or assertion replay key.
- PEP decision caches degrade to cache misses when the shared cache is unavailable.
- Browser session authorization reads the session repository directly. Use the same authoritative store across instances and upgrade all readers together. Old session cache keys expire by their existing TTL; do not flush the shared replay guards.
- File storage with Redis or Valkey cache is not multi-process safe; `qidd` warns at startup and SQL storage should be used for multi-instance deployments.

## Key Material

`qidd` stores generated local key material in `qid-state/` next to the primary config file.

Protect this directory as secret material:

- private signing keys are written here for local keyrings.
- workload CA private key is written here when generated.
- public keys are used for JWKS and PEP assertion verification.

Configured local keyrings produce deterministic filenames based on keyring name and algorithm. The default ES256 key uses `signing-key.pem` and `signing-key.pub.pem`.

Set `QID_KEY_PASSPHRASE` or `crypto.key_passphrase_file` to enable encrypted local signing key storage. With a passphrase configured, new local keys are written as `.pem.enc` files, and existing plaintext PEM files are migrated to `.pem.enc` with the original moved to `.bak`.

Before deleting a `.bak` plaintext key, verify daemon startup and JWKS publication with the encrypted key and make sure the encrypted file is included in backup/restore procedures. A lost passphrase makes the encrypted signing key unrecoverable.

Local signing is available in the default build. Official qidd release binaries
include AWS KMS ES256 support; custom qidd builds enable it with
`cargo build -p qidd --features aws-kms-signer`. Build the worker separately
with `cargo build -p qid-worker --features aws-kms-signer` to sign audit
archives. Audit-only keyrings are not used or published by qidd. `hsm`,
`pkcs11`, and non-AWS KMS providers remain unsupported. For each KMS keyring:

- Set `signer.uri` to an `aws-kms://` alias, key ID, or KMS key ARN, and set
  `signer.public_jwk` to the real public ES256 JWK for that key. The placeholder
  aliases and coordinates in `high-assurance-remote-signers.yaml` are not
  production values. `qidc check` validates the document only; it does not
  contact AWS.
- Use an AWS KMS `ECC_NIST_P256` key with `SIGN_VERIFY` usage and
  `ECDSA_SHA_256`, and grant `kms:GetPublicKey` and `kms:Sign` to the process
  that uses the selected key. qidd binds its keys at startup and qid-worker
  binds its audit key for the job. A mismatch in KMS metadata or public
  coordinates fails closed.
- Set `AWS_REGION` or the active AWS profile's region to the region containing
  the key (the ARN's region when using a key ARN). `ops.cluster.region` is not
  an AWS SDK override. Credentials use the AWS SDK's standard environment,
  shared-profile, and workload credential chain. Missing region or credentials,
  a denied `GetPublicKey` call, and key/JWK mismatch prevent binding the key. A
  denied `Sign` call fails signing at request time. Do not put AWS credentials
  in qid configuration.
- `signer.timeout_ms` bounds each AWS KMS request and defaults to 30000 ms. A
  key alias is resolved to its immutable key ARN when the signer is bound. To
  adopt a replacement key, update the public JWK and restart qidd or run a new
  worker job, as applicable. Retain trusted copies of old audit public JWKs
  to verify archives signed before rotation.

## PEP Operations

PEP integration is a control-plane contract, not a proxy runtime embedded inside qid.

Operational rules:

- Keep `decision.fail_policy: deny` unless a registration explicitly owns fail-open for post-auth internal/storage errors; `edge-pep` always keeps `deny`.
- Keep assertion TTL short.
- Register each PEP audience explicitly.
- Enable replay protection for PEP credentials and assertions.
- Treat body-provided edge, route, realm, audience, and capability values as declarations to verify against the authenticated registration.
- Do not send raw request bodies to qid for ordinary policy decisions.
- Transfer selected headers only through explicit allowlists and redaction.
- Expect the PEP to revalidate mapped effects against local policy before enforcement.

When a PEP cannot reach qid, cannot authenticate, receives an invalid response, or maps an unsupported effect, the safe operational behavior is fail closed.

## Metrics and Logs

The daemon writes its logs in the format the configuration selects, `json` by default. It does not redact personally identifiable information from them. Configure:

```yaml
observability:
  logs:
    format: json
  metrics:
    listen: "127.0.0.1:9464"
```

### Optional OTLP tracing

Build the daemon with `cargo build -p qidd --features otel-otlp --locked` to
export spans using OTLP/gRPC (protobuf, not OTLP/HTTP). Export is **disabled by
default**, even in that build. Enable it only with an explicit collector URL:

```yaml
observability:
  tracing:
    endpoint: "http://127.0.0.1:4317"
    service_name: qidd
    scheduled_delay_ms: 5000
    export_timeout_ms: 3000
    max_queue_size: 2048
    max_export_batch_size: 512
```

All values other than `endpoint` above are their defaults. Omit `endpoint` (or
set it to null) to disable export. Setting it on a binary without `otel-otlp`
is a startup error, not a silently ignored option. The endpoint must be an
absolute `http` or `https` URL with a host and no credentials, query or fragment.
Use HTTP for a trusted local collector; HTTPS validates the server name and
certificate chain using the platform's normal certificate roots. There is no
insecure TLS mode. qidd selects the same AWS-LC crypto provider as its native
TLS server before initializing tracing, avoiding ambiguous dependency backend
selection. gRPC supplies its own service path; a URL path is not an
OTLP/HTTP ingestion path. Errors do not echo the endpoint or collector response.

`QID_OBSERVABILITY__TRACING__ENDPOINT` can supply the endpoint through the normal
qid configuration environment overlay. The validated qid endpoint and timeouts
are not overridden by `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or the SDK's timeout variables. Other
exporter-level environment settings (such as OTLP headers/compression) retain
the upstream exporter's behavior; no authentication/propagation integration is
added by qid. Service name, batching, resource and sampling are owned by the qid
configuration/initializer, not the SDK environment defaults.

One subscriber writes existing JSON/text logs and exports spans, including the
HTTP middleware's `http_request` span and its child spans. `RUST_LOG` filters both
surfaces, defaulting to `info` when absent or invalid. In-process parent/child
trace linkage is preserved; roots are sampled and children respect their parent.
Arbitrary tracing log events (including error events) are **not** exported as
span events. Logs themselves are unchanged and are not redacted. No additional
request headers, query strings or bodies are attached to spans. Existing span
fields, including request IDs and paths, still need an appropriate collector
access/retention policy. Prometheus configuration and behavior are unchanged.

Export is best-effort, not an audit delivery guarantee: an unreachable collector
does not prevent startup or request handling. The SDK queues completed spans in
memory, exports on the delay or batch threshold, drops on queue overflow, and
discards failed/timed-out batches rather than persisting/retrying them. The queue
and batch sizes must be positive with batch <= queue; both durations must be
positive. One batch is exported at a time, with `export_timeout_ms` bounding both
transport and SDK export work. Tune these configuration values for the desired
memory/latency/loss tradeoff; periodic failures need collector-side monitoring.

On normal shutdown, and on returned startup/serve errors after initialization,
qidd explicitly flushes completed spans and shuts down the retained SDK provider
in `spawn_blocking` while Tokio is still running. This avoids blocking a
current-thread runtime and does not wait for the normal batch delay. Shutdown can
still take multiple export timeouts when draining a full queue; it is bounded by
the configured finite queue/batch work and per-export timeout. Flush/shutdown
failure returns a sanitized error if the daemon was otherwise successful; an
existing daemon error remains the primary error. Abrupt process termination or
spans still open at shutdown can lose spans.

Shared Signals SET delivery is best-effort and is not persisted for retry.
When a publisher’s queue fills, qidd drops the incoming event and logs a warning
rather than blocking identity operations. After
HTTP and network-AAA listeners stop, qidd unregisters its publishers and gives
accepted events and in-flight sends up to five seconds to finish before closing
storage. It cancels remaining delivery tasks when that deadline expires, so
both queued events and in-flight deliveries can be lost.

HTTP request metrics include:

- `qid_http_requests_total`
- `qid_http_request_duration_seconds`

Hot-path control-plane metrics include:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `qid_token_issued_total` | `grant_type`, `realm` | Successful OAuth token responses. |
| `qid_token_issue_duration_seconds` | `grant_type`, `realm` | Token endpoint issuance latency. |
| `qid_login_failures_total` | `realm`, `reason` | Failed password login attempts by stable error code. |
| `qid_policy_decision_duration_seconds` | `realm` | Policy decision latency for PEP-facing checks. |
| `qid_audit_append_failures_total` | none | Admin audit append failures. |
| `qid_proxy_pep_decision_cache_hits_total` | none | PEP decision cache hits. |
| `qid_proxy_pep_decision_cache_misses_total` | none | PEP decision cache misses. |
| `qid_proxy_pep_decision_fail_open_total` | none | PEP decisions answered fail-open (`fail-open` allow, post-auth system error only). |

Metrics bind addresses must not be unspecified addresses such as `0.0.0.0:9464`. Metrics labels should remain low-cardinality and should not contain user IDs, email addresses, tokens, selected header values, or raw unbounded paths.

## Audit

Audit is represented in storage and can be exported or verified through admin routes and worker jobs.

Useful API groups:

- `/admin/api/v1/audit`
- `/admin/api/v1/:realm/audit`
- `/admin/api/v1/audit/export`
- `/admin/api/v1/:realm/audit/export`
- `/admin/api/v1/audit/verify`
- `/admin/api/v1/:realm/audit/verify`
- `/admin/api/v1/audit/retention`
- `/admin/api/v1/:realm/audit/retention`

Worker jobs:

```sh
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-retention-evaluate --realm corp
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-retention-execute --realm corp --archive-dir /var/lib/qid/audit-archive
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-worm-archive --realm corp --archive-dir /var/lib/qid/worm
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-siem-deliver --realm corp --endpoint-url https://siem.example.com/audit
```

### Signed audit archives

Declare a keyring with only `purposes: [audit_log]`, `signer.type: kms`, an
`aws-kms://` URI, and the key's ES256 public JWK. Use a different key from the
OIDC signing key. A realm archive selects the exact realm key first, otherwise
one unique global key (one without `realm_id`); an all-realm archive requires
one unique global key. The job fails if no applicable key exists. Unrelated
unselected keys do not downgrade or alter the selected key: an exact realm
match wins even when an unused global or other-realm key is invalid or
ambiguous, and global uniqueness is only checked when falling back or for an
all-realm archive. Archives are unsigned only when no `audit_log` keyring is
configured. An inapplicable, ambiguous, mixed-purpose, or unsupported audit
configuration fails the job rather than falling back to an unsigned archive.

With an audit key, `audit-worm-archive` and `audit-retention-execute` sign the
exact version 2 manifest bytes before writing any objects. The `.manifest.jws` is a
standard detached compact ES256 JWS with a protected `kid`, covering the body
digest, chain bounds, and any timestamp evidence in the manifest. The sidecar
location is reported with the other archive objects. A signing or required
sidecar-write failure yields neither archive success nor purge readiness; a
write failure can leave partial WORM objects without a completed manifest.

Verify offline using the unchanged archive files and a trusted copy of the
matching audit **public** JWK obtained independently of the archive:

```sh
qid-worker audit-worm-verify --manifest archive.manifest.json \
  --signature archive.manifest.jws --body archive.jsonl --pinned-jwk audit-public.jwk.json
```

The command requires no AWS access, runtime config, or database. It checks the
signature, body digest, event count, and manifest bounds. An archive may contain
a contiguous segment rather than the full chain, and an all-realm archive may
contain one independent segment per realm stream. Each segment may start with a
predecessor outside the archive; verification checks the links in the archive
but does not prove the omitted history before the segment, including that
predecessor. The command authenticates any timestamp evidence recorded in the
manifest, but does not verify the separate TSA response or its trust roots.

### Trusted timestamps

For audit evidence that requires an independently trusted time, configure an RFC 3161 TSA and one or more PEM trust-anchor bundles:

```sh
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-worm-archive \
  --realm corp \
  --archive-dir /var/lib/qid/worm \
  --tsa-url https://tsa.example.com/timestamp \
  --tsa-ca /etc/qid/tsa/root-ca.pem
```

The worker hashes the JSONL audit body with SHA-256, sends a nonce-bearing RFC 3161 request, verifies the response imprint, nonce, CMS signature, time-stamping EKU, and certificate path, then archives the `.timestamp.tsr` response beside the body and version 2 manifest. TSA acquisition or verification failure aborts the archive job before any object is written. The current verifier accepts ECDSA TSA signing keys on P-256/P-384; configure a compatible TSA. The same TSA options are available on `audit-retention-execute`.

### SIEM delivery

SIEM delivery posts to the configured HTTPS endpoint by default, with a 10-second timeout and redirects disabled. Use `--dry-run` only to capture a request without sending; it reports `skipped_dry_run` and leaves the queue entry pending. Notification `--provider` is likewise an HTTPS JSON endpoint URL.

SIEM delivery failures are persisted in `siem_delivery_queue`. Retryable failures stay `pending` with `next_retry_at`; exhausted failures become `dead` and can be inspected or redriven. Both `failed_retryable` and `failed_permanent` reports exit nonzero so a scheduler cannot mistake them for success:

```sh
cargo run --bin qidc -- --config /etc/qid/qid.yaml ops siem-dlq-list --status dead
cargo run --bin qidc -- --config /etc/qid/qid.yaml ops siem-dlq-redrive --id <delivery-id>
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml audit-siem-redrive --id <delivery-id>
```

## Backup and Restore Helpers

Configure backups under `ops.backup`. The two fields declare an external backup target and expected schema version; they are not evidence a backup ran. Backup enabled requires:

- `object_store_uri` (declared external backup target)
- `migration_version` (expected schema version)

Generate a manifest:

```sh
cargo run --bin qidc -- --config /etc/qid/qid.yaml ops backup-manifest \
  --object users:/backups/users.json \
  --object clients:/backups/clients.json
```

Plan restore:

```sh
cargo run --bin qidc -- --config /etc/qid/qid.yaml ops restore-plan \
  --manifest manifest.json \
  --target-cluster-id prod-a
```

Dry-run restore execution:

```sh
cargo run --bin qidc -- --config /etc/qid/qid.yaml ops restore-execute \
  --manifest manifest.json \
  --target-cluster-id prod-a \
  --source-dir /backups \
  --target-dir /restore \
  --dry-run
```

The local restore helper requires relative manifest object paths and refuses
existing symlink or reparse-point components in its source and target trees.
Overwrite of an existing regular file stages a replacement in the same
directory and swaps the entry only after its bytes and access metadata are
ready. On Unix, metadata inspection tries a read-only handle and falls back
to write-only, so readable read-only and writable unreadable incumbents remain
eligible when their ACL metadata can also be retained. The Unix stage starts
at mode `0600`; incumbent uid/gid, ACL and ordinary permission bits are
applied before bytes are written through the already-open handle, with
incumbent setuid/setgid bits (`0o6000`) cleared and never reapplied, then
`rename` replaces the file. An overwritten file therefore never remains
set-ID, even when the incumbent was. Linux preserves
`system.posix_acl_access`, including its absence (clearing any
default-ACL-inherited access ACL); macOS uses descriptor-based
`fcopyfile(..., COPYFILE_ACL)`. Windows applies the incumbent DACL and its
protected/unprotected inheritance state before writing, then calls
`ReplaceFileW` without ignore-merge flags. Other Unix targets fail closed rather
than dropping ACLs. A failed write or metadata step leaves incumbent bytes
unchanged; replacement breaks hard links so outside entries retain their old
bytes. If required metadata cannot be retained, overwrite fails before
replacing and never truncates in place. Creation of a missing object is
staged separately from replacement of an existing file. New bytes go to a
unique same-directory stage (`.qid-restore-<ulid>.tmp`) with
directory-inherited permissions. After the staged write is complete and
synced, the stage is published with an atomic no-clobber operation: Linux
`renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`, or Windows
`MoveFileW` without replace. Other platforms fail closed rather than use direct
writes. A target that appears before commit is never replaced; publication
reports `target object appeared during restore` and removes only the stage,
reporting any cleanup failure. A staged write failure never creates a final
entry. Non-regular targets are rejected. Path checks use filesystem paths, not descriptor-relative
no-follow operations, and are not race-free; prevent concurrent changes to
either tree while restoring. No power-loss durability is claimed.

## Emergency Read-Only

`ops.emergency.read_only` is a restore/orchestration interlock used by restore planning and execution, not daemon-enforced read-only. Set it when orchestration should treat the cluster as refusing operational writes while a restore is planned or executed.

```yaml
ops:
  emergency:
    read_only: true
```

`ops.cluster.multi_region_active_active` is a declared topology label, not validated active-active HA or leader election. It records deployment intent alongside `cluster_id`, `region`, and `node_id`; qid does not prove multi-region replication or elect a global leader from this flag.

## Password reset mailbox binding

When introducing recipient binding, retire all outstanding reset links. SQL
migration `20261226000003` does this automatically. For File, stop writers,
back up the document and replace `risk_json` in every password reset token
with `"recipient_hash": null` before reopening it. Never infer the delivery
address from today's account. Keep the rows for issuance accounting and the
original consumption timestamps for history. Users need to request new links.

## File store write recovery

Reserve `<store>.stage` beside the main store. Store files cannot live inside
any `*.stage` directory. Under the process lock, the first save creates the
directory exclusively and writes and syncs `owner` before staging. Its exact
contents are `qid-file-store-stage-owner:v1\n<basename>\n` (LF separators).
Each save exclusively creates `current.tmp` there, writes and syncs it, then
atomically renames it over the main store. Directory syncs are best effort;
power-loss durability of directory entries is not guaranteed.

On writable open, qid discards a regular `current.tmp` only if the regular
root `owner` file matches exactly. Otherwise that regular slot blocks open.
Symlinks and nonregular blockers are left untouched. An existing directory
without a valid marker blocks saves even if the slot is absent. Old or
malformed namespaces are never migrated automatically. Stop all writers,
verify the main store, move the entire ambiguous `<store>.stage` directory
aside intact, then retry. A sibling `<store>.tmp` from an older version is
unowned data: qid leaves it untouched and never reads or promotes it; inspect
it separately during upgrades. Protect staged bytes as sensitive data: they are
never authoritative and must never be promoted as a backup.

## Push and Protocol State Cleanup

`qid-worker push-cleanup` is a one-shot, bounded cleanup operation. Configure an
external scheduler to invoke it repeatedly with the current QID configuration;
QID does not schedule the command. Each invocation deletes up to `--limit`
expired records independently for push, authorization codes, access tokens, sessions, refresh families, OIDC authorization continuations,
pushed authorization requests, device authorization grants, CIBA grants, CIAM attestations, AAuth agent
enrollments, AAuth person-token interactions and grants, admin elevations, and
DCR initial access token usage
(default `100`, range `1..=1000`). With file storage, the worker can open the
store only when the server or another process does not hold its exclusive lock.
While qidd owns the file store, it removes expired push records, authorization codes, access tokens, sessions, refresh families,
OIDC continuations, pushed authorization requests, device authorization grants and CIBA grants every
`ops.cleanup.file_protocol_state_interval_seconds`, up to
`ops.cleanup.file_protocol_state_batch_limit` records of each type per pass.
Schedule the worker for SQL stores and for other categories while qidd is
stopped on file stores. The live file store also reclaims up to 100 expired
DCR counters per successful metered registration.

Browser sessions are removed strictly after absolute expiry, not at the
idle deadline. Refresh families are removed at or after `refresh_expires_at`
only once their session and all linked access tokens are gone. This keeps
logout recipients available for stored sessions and prevents cascading token
deletion. Audit history and queued logout deliveries are independent. The
worker includes `sessions_deleted` and `token_families_deleted` in `deleted`.

Access tokens (JWT and opaque, revoked or not) become eligible at `expires_at`.
The worker includes `access_tokens_deleted` in `deleted`. Cleanup leaves refresh
families and reuse detection intact. Size each batch and interval to keep up
with issuance, including refreshes.

Authorization codes, spent or not, are deleted at or after `expires_at`
(`authorization_codes_deleted` in the worker total). Spending a code clears
its selectors immediately but retains the row for reuse detection until expiry.
Both maintenance paths separately clear UserInfo selectors on a bounded batch of expired
refresh families (`selector_rows_cleared`); revocation clears them immediately.

PAR payloads, spent or not, are removed at or after `expires_at`
(`par_requests_deleted` in the worker total).
Removing expired CIBA grants also deletes unconsumed Ping notification credentials.

Pending push records remain available through the largest effective quota-history
horizon across realms: each realm uses the greater of its issuance window and
configured retention floor, with a 24-hour floor when retention is unset. Login
rows are removed only when immutable expiry is strictly older than that horizon;
pending registrations must also be expired and have original issuance strictly
older than the horizon. Enrolled and revoked authenticator records are retained.
Expired OIDC continuations, including consumed records, CIAM attestations, AAuth
agent enrollments (revoked or not), AAuth person-token interactions and grants,
and DCR usage counters become eligible for removal at their expiry.

```sh
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml push-cleanup --limit 100
```

## Directory Synchronization

`qid-worker directory-sync` performs a one-shot sync. For periodic sync, a
deployment-owned scheduler selects its own interval and invokes the worker with
the current deployed QID configuration for enabled pull providers. The provider
list/detail HTTP routes require an already authorized administrator elevation;
the scheduler does not need to call them or obtain a separate API credential.
QID does not enqueue, track, or lock periodic jobs; HTTP `/sync` and
`/sync/status` remain unsupported. The external scheduler must enforce
single-flight per `(realm, provider_id)`, including across scheduler instances.

For LDAP/Active Directory, sequential replay of the same provider snapshot
updates matching provider-owned users and reports unchanged rows; this does not
make overlapping runs safe. A CSV provider rereads the whole configured HR
file on every invocation and has no persisted file cursor or cross-run receipt.
The scheduler/operator must supply fresh, unconsumed lifecycle rows or rotate
its input; replayed CSV rows can apply lifecycle actions again. Duplicate
`external_id` values within one CSV batch are rejected before any write.

For a one-shot sync, use `qid-worker directory-sync` with the configured
provider. The worker reads provider settings from its `--config` file, so use
the current QID configuration for the same realm. `--dry-run` fetches and
plans without writing: it reports status `planned` with the same counters a
real run would apply, writes no users, and records no audit event.
Errors and conflicts fail a plan exactly as they fail a run:

```sh
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml directory-sync \
  --realm corp \
  --provider-id ad-main
cargo run --bin qid-worker -- --config /etc/qid/qid.yaml directory-sync \
  --realm corp \
  --provider-id ad-main \
  --dry-run
```

A normal JSON report has status `completed`, `planned` (for `--dry-run`),
`skipped_disabled`, or `failed`.
A `failed` report exits nonzero, and so does any report with a nonempty
`report.errors` array — including an audit append failure on an otherwise
`completed` sync, where directory mutations may already have occurred. A
`planned` report exits zero unless it carries errors; like a `completed`
report, a nonempty `report.errors` array makes it exit nonzero. A
disabled provider or directory reports `skipped_disabled` with an empty errors
array and exits zero. Configuration, connector, or storage errors can abort
with a nonzero exit before a JSON report exists. The HTTP status route does
not provide job state; the external scheduler owns its run history.

For JSON-based lifecycle testing or one-off sync, `--provider-id` must remain stable for the directory provider. LDAP rows retain the raw DN as SCIM `externalId` and record ownership in the internal server-owned `directory_provider_id` (never in `enterprise_json`, which SCIM clients can forge). Existing rows without an owner need explicit internal migration; ownership is never inferred from `enterprise_json`, even with a single provider. SCIM clients cannot change or remove `externalId` on provider-owned users. An unowned row whose `externalId` collides with an incoming DN fails the sync with a conflict before any write; unrelated ownerless rows do not block sync.

```sh
cargo run --bin qid-sync -- --config /etc/qid/qid.yaml hr-import --realm corp --input hr.json
cargo run --bin qid-sync -- --config /etc/qid/qid.yaml ldap-sync --realm corp --provider-id ad-main --input ldap.json --deactivate-missing
```

## SCIM Outbound Provisioning

`qid-worker scim-outbound-sync` sources only the selected realm's stored
`ScimUser` and `ScimGroup` registry. Populate that registry through SCIM or
configured directory/HR provisioning first. Login `User` rows are not sources:
email equality is not a trusted link, and login `locked_until` never changes
outbound lifecycle state. Users render `active = active && deprovisioned_at is
None` from server-owned lifecycle state. Inactive/deprovisioned users are retained
as inactive remotely and excluded from group membership.

The identity key is the source user's existing `external_id`, otherwise its
SCIM record ID. Groups use their SCIM record ID as externalId. Renaming a login
or group does not change the key. Duplicate or empty source identity keys are
refused. Do not change these keys during a sync. Each lookup uses an escaped,
URL-encoded `externalId eq <JSON string>` filter and checks complete list metadata,
exact identity, a unique resource and a nonempty remote ID. Only a complete zero
result permits POST. Drift permits PUT only at that remote resource's encoded ID
path; no drift sends no write. A created user's ID is resolved by another lookup
before it can be used in group membership. Membership references must identify
realm SCIM users; unresolved/foreign references and duplicate members fail closed.
Member order and server-added display labels do not create membership drift.
Nested group references are not resolved by the worker; the group planning API
remains available for callers supplying their own remote member references.

Orphan cleanup is disabled by default and must be explicitly selected with
`--orphan-action`; `--apply` alone does not enable it. Before cleanup or any other
remote writes in such a run, every inventory page must have consistent totals,
indices, lengths, unique IDs/externalIds and bounded progress within the configured
inventory budget. A partial, ambiguous, malformed or changing inventory aborts
rather than becoming deletion authority. Review a dry-run against the dedicated
realm endpoint before opting into cleanup. See [CLI policy and defaults](cli.md#scim-outbound).

Schedule this one-shot job externally and enforce single-flight per realm and
endpoint, including across scheduler instances. Remote SCIM has no cross-request
transaction: a lookup/write race cannot be eliminated without provider-side
externalId uniqueness and concurrent runs are not safe. Transient failures do not
trigger blind POST retries; rerunning reconciles again. Existing mapping, drift,
retry-planning, execution, group and orphan library APIs remain available. No
local storage schema or durable sync cursor is added.

## Network AAA

In addition to HTTP, the `network-aaa` profile starts UDP accounting and at least one authentication listener: UDP RADIUS, RADIUS/TLS (RadSec Access-Request only), or both. RadSec-only authentication does not open a UDP authentication socket. The CoA/Disconnect listener is optional; when enabled, it authenticates requests and returns CoA-NAK or Disconnect-NAK with Error-Cause 406 (Unsupported Extension), because qid has no NAS session-action handler. It does not change session authorization or disconnect users, and is not end-to-end dynamic authorization.

RADIUS/DTLS is not implemented. This includes RFC 7360 and DTLS 1.3 from RFC 9147; `qid-network` does not expose a UDP DTLS transport or configuration placeholder.

CAPPORT bind/unbind/lookup state is process-local and not shared across qidd
instances. Restarts discard bindings; a lookup routed to another instance can
report `not_bound`. Use one qidd instance while binding is enabled. qidd does
not publish RFC 8908 status: the network enforcement point must report the live
access state it observes, because a qid session or binding does not establish
that the network has admitted the client.

If RadSec is enabled, configure separate [RadSec and EAP-TLS material](configuration.md#profiles), including the per-realm RadSec leaf pins. The RadSec listener requires mutual TLS with a pinned client leaf, disables TLS session resumption, and accepts 20–4,096 byte RADIUS frames using the packet Length. Each realm defaults to at most 128 simultaneous RadSec streams and a 10-second TLS handshake deadline; authenticated connections are reclaimed after the configured idle, frame, and write deadlines (see the RadSec limits in [configuration](configuration.md)), freeing their slot for a healthy peer. It handles Access-Request only; accounting and CoA remain on UDP. The configured realm shared secret and a valid Message-Authenticator are still required over both transports.

The full `network-aaa` profile requires EAP-TLS on every enabled authentication listener. The RadSec certificate admits the NAS; only a mapped certificate from the separate EAP-TLS exchange authorizes the user and enables MPPE keys. The configured EAP-TLS client-CRL and server-OCSP policies still apply to that exchange, not to the outer RadSec certificates. An unmapped outer leaf is disconnected without a RADIUS reply. These are qid runtime capabilities, not a generic RadSec or NAS interoperability claim.

qid's Access-Accept, Access-Reject and Access-Challenge responses include a first-position Message-Authenticator. Configure a capable NAS to require and validate both this attribute and the legacy Response Authenticator; NAS capabilities vary, and qid cannot enforce the NAS-side policy. This guidance applies to access responses, not Accounting or CoA responses.

## Sister-Product Smoke

`examples/qpx-e2e/run.sh` is a development smoke for one concrete qpx sister-product PEP registration flow.

The script requires a compatible `qpxd`, starts `qidd`, creates a test subject/session, gets a client credentials token, fetches a PEP assertion, and exercises fail-closed JWT validation, AuthZEN authorization, and RFC 7662 introspection through qpx. It fails before starting services if either qpx configuration is invalid or the qpx binary is unavailable.

```sh
bash examples/qpx-e2e/run.sh
```

Useful environment variables:

- `QID_QPX_E2E_TMP_DIR`: use a fixed temp directory.
- `QID_QPX_E2E_KEEP_TMP=1`: keep temp files.
- `QPXD_BIN`: path to qpxd binary; defaults to `../qpx/target/debug/qpxd` relative to the qid repository.
