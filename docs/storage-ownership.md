# Storage ownership inventory (qid-storage)

Factual inventory of the ID-keyed persistent writes in the two `qid-storage`
backends: the file backend (`qid-storage/src/file/`) and the SQL backend
(`qid-storage/src/sql/`). One section per crate module, sorted by module name.
Every claim names the owning file and method; `file:line` locators point at the
named method and are not a stability guarantee. Where a rule is not in the code,
the cell says so instead of guessing.

Scope: every write the repository traits declare. That is the writes that
persist a record under an ID the caller supplies or that the record is keyed by
(create / store / update / upsert), the one-shot consumption, revocation,
approval, poll, mutation and deletion writes, and the owner-scoped deletes that
carry the ownership contract. The traits declare 133 write methods, all listed in the tables below. The push lifecycle table also shows its owner-bound reads
for context.

Terminology used in the tables:

- **owner key** - the realm, tenant or user the record belongs to, and whether
  the record is realm-scoped, token/replay-scoped, or an internal record that is
  not tenant-scoped.
- **identity key** - the immutable key that names the record inside its owner
  (for example the SPIFFE ID of a workload identity, the email of a user, the
  `request_uri` of a PAR request).
- **same-owner collision** - what the code does today when a second record
  arrives for the same owner with the same identity key: the error returned, or
  the documented overwrite / no-op.

Error vocabulary used below, taken from the code:

- `QidError::Conflict`, `QidError::BadRequest`, `QidError::NotFound` are
  returned directly by the backends.
- The SQL backend funnels every other database error through
  `storage_to_qid_error`, which produces `QidError::Storage`
  (`qid-storage/src/sql/row.rs:10`). A plain `INSERT` that violates a primary
  key or a `UNIQUE` index therefore surfaces as `Storage`, not as `Conflict`.
- `ownership::ensure_same_binding` returns `Conflict` when an incumbent record
  is bound to a different owner (`qid-storage/src/ownership.rs:6`,
  `qid-storage/src/ownership.rs:12`); it runs under the file store's exclusive
  write lock.
- `ownership::ensure_upsert_applied` returns `Conflict` when an atomic SQL
  upsert with an owner/identity predicate changed no row
  (`qid-storage/src/ownership.rs:19`, `qid-storage/src/ownership.rs:24`).

Where a backend's behaviour differs from the other's, both files are named.

## Email challenge admission

`try_issue_email_challenge` is the shared atomic admission for email magic-link
login and session-bound email verification. It persists before delivery under a
per-(realm,user,purpose) rolling quota; consumed, expired, failed-delivery and
newer records count. Both backends check the current realm/user and exact stored
address. Magic-link admission still requires a verified email and digest-pair
proof; email verification requires an unverified email and no magic-link proof.
Duplicates return `Conflict` without overwriting the incumbent; quota or owner
ineligibility returns false without insertion. File admission holds the exclusive
save/store locks through persistence with rollback on error, including interval
flush mode. SQL uses `BEGIN IMMEDIATE` on SQLite, or a purpose-bound advisory
transaction lock and owner-row lock on PostgreSQL, before counting and inserting.
See `qid-storage/src/file/ciam.rs` and `qid-storage/src/sql/ciam.rs`.

## The ownership contract

One shape covers every migrated write. A resource states three things and
the backends enforce them in their own idiom:

- the **owner key** - the realm, tenant or user the record belongs to;
- the **identity key** - the immutable key that names the record inside its
  owner, so a second record with the same identity belongs to no one;
- the **collision rule** - what a write does when the identity key is
  already taken: refuse and leave the incumbent unchanged, or replace the
  incumbent.

The file backend holds the store's exclusive write lock, so it checks the
owner and identity keys there and refuses before the write. The SQL backend
lets the table's primary key and unique indexes refuse the duplicate inside
the statement, so no read precedes the write and no duplicate can slip
between a check and an insert. The two idioms differ; the outcome does not.

Shared helpers in `qid-storage/src/ownership.rs` classify common error
outcomes, while each concrete File or SQL method enforces the documented
semantics through lock-protected checks or atomic statements:

- `ensure_same_binding` - the file path, under the write lock, refuses a
  write whose identity key is bound to another owner; the SQL client update
  reuses it after the guarded statement to classify a zero-row result.
- `ensure_upsert_applied` - the SQL path translates a zero-row atomic write
  into `Conflict` when a duplicate identity, owner/identity predicate, or
  one-shot lifecycle predicate refused it.
- `ensure_row_present` - the SQL path refuses a write that changed no row
  because the record is gone.
- `user_email_conflict` - the refusal a user write earns when the realm
  already holds the email for another user.
- `file::insert::insert_new` - a typed create-only map operation, called under
  the exclusive store lock, reads the global ID and optional `(owner, identity)`
  projection itself, refuses a taken key before mutation, and inserts only
  when both keys are clear. Its private `InsertIdentity` implementations
  cover `PolicyBundle`, `User`, `ScimUser`, `ScimGroup`, `Client`,
  `ParRequest`, `DeviceAuthorizationGrant`, and
  `BackchannelAuthenticationGrant`.
  `ParRequest` and `BackchannelAuthenticationGrant` use only their record IDs;
  device user codes are globally unique. `User.email=None` has no identity key,
  matching SQL's multiple-NULL behavior. ID conflicts take precedence on the
  file path and retain the resource's existing messages.
- `ClientRepository::update_client` - the File path checks the incumbent
  `(realm_id, client_id)` binding with `ensure_same_binding` under the exclusive
  store lock before replacement and refuses a missing record with `NotFound`.
  SQL keeps the same binding in its static atomic update predicate and classifies
  zero-row results, including a missing record as `NotFound`.
  The two implementations are in `qid-storage/src/file/client.rs` and
  `qid-storage/src/sql/client.rs`; the trait is `ClientRepository`.

The inventory tables below record owner keys, identity keys, collision rules,
and backend behavior. Shared helpers standardize error outcomes; they do not
execute or dispatch resource writes. Each backend retains resource-specific
enforcement under the File write lock or in its static SQL statement.
Replacement, append-only and lifecycle operations remain separate; the
create-only primitive does not apply to them.

The migrated families are the workload identity, the client, the CIAM
consent grant, the user, the realm, the device, the FedCM identity, the service
account, the WebAuthn credential, the policy bundle, IGA access requests,
approvals, access grants, JIT privilege grants, and access review campaigns.
All documented create collisions now agree across backends: a taken record ID
or identity key is refused, the incumbent is preserved, and the resource's
documented classifier is returned. That includes generated token identities
such as authorization codes, token families, access tokens, PAR requests, and
device or backchannel grants. A write whose same-owner semantics are "replace"
(an upsert of a configuration record) states that on purpose.

The rows for one-shot consumption, bounded attempts, revocation, approval, poll,
mutation and deletion writes record a second class of difference. A write whose
identity key is a token the product generates, or a record the caller owns, asks
its backend whether the record is still in play. The SQL statement's WHERE
clause cannot distinguish an unknown ID from an existing record that no longer
meets the operation's preconditions, so the update matches no row in both
cases. The backend may classify the zero-row result with a post-write lookup to
preserve the intended errors.
For `attempt_ciam_verification_challenge`, SQL classifies a zero-row update with
a post-write owner lookup, matching the file path's `NotFound` for missing or
foreign-realm records and `Conflict` for an unusable challenge owned by the
realm (wrong hash, expired, exhausted or already consumed).
For `consume_password_reset_token`, SQL now classifies a zero-row update with
a post-write existence lookup, matching the file path's `NotFound` for an
unknown ID and `Conflict` for an already consumed token.
The reverse shape is there too: `revoke_token_family(id, realm_id)` returns
success without changing a missing or foreign-realm family in either backend.
Both accept repeated same-realm revocation.

## admin

Model types: `Admin`, `AdminElevation`, `AdminApproval`. The owner is the
tenant (`tenant_id`); the table declares `UNIQUE(tenant_id, subject)`
(`qid-storage/migrations/20250626000001_admin_tables.sql:7`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `upsert_admin` - `Admin` | tenant (`tenant_id`) | globally unique `id` bound to `(tenant_id, subject)`; unique natural identity | roles | Both backends refuse an ID bound to a different natural identity with `Conflict`, even if the requested natural identity already exists. File checks the ID under the exclusive write lock before resolving the natural identity, and refuses ambiguous legacy matches without mutation. SQL uses a static atomic natural-key upsert with a `NOT EXISTS` ID-binding predicate; unique violations and zero-row refusals become `Conflict`, other errors remain storage errors. Same-natural-identity writes (including a different unused supplied ID) update only roles, preserving the incumbent ID, `created_at`, and elevation/approval references. | file `qid-storage/src/file/admin.rs::upsert_admin`; sql `qid-storage/src/sql/admin.rs::upsert_admin`; schema `qid-storage/migrations/20250626000001_admin_tables.sql`; shared contract `qid-storage/tests/support/contracts/admin_audit.rs::assert_admin_upsert_preserves_identity`; File legacy regression `qid-storage/tests/ownership_contract.rs::admin_legacy_file_ambiguity_fails_closed_without_changes` |
| `store_admin_elevation` - `AdminElevation` | tenant (`tenant_id`) | globally unique record `id` | none; elevation claims and expiry belong to the immutable record | Both backends reject duplicate IDs with `Conflict` and preserve the incumbent; expiry reclamation is a separate bounded operation. | file `qid-storage/src/file/admin.rs`; sql `qid-storage/src/sql/admin.rs`; schema `qid-storage/migrations/20250626000001_admin_tables.sql:10` |
| `cleanup_expired_admin_elevations` | none | expiry `<= now` inclusive | expired elevations only | File uses an ordered in-memory selection under the write lock; SQL uses the expiry index. Each call deletes at most `limit`; the scheduled `push-cleanup` command invokes it independently of issuance. | `qid-storage/src/file/admin.rs`; `qid-storage/src/sql/admin.rs`; `qid-worker/src/cli.rs` |
| `store_admin_approval` - `AdminApproval` | tenant (`tenant_id`) | globally unique record `id` | approver, target, reason, `approved_at`, `expires_at`, one-shot `consumed` | File: an existing ID is refused with `Conflict` under the exclusive write lock (`qid-storage/src/file/admin.rs:62-66`). SQL: `ON CONFLICT(id) DO NOTHING` and `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/admin.rs:85`, `qid-storage/src/sql/admin.rs:98`). Both refuse same-tenant and cross-tenant collisions and preserve the incumbent, including consumed state. | file `qid-storage/src/file/admin.rs:62-66`; sql `qid-storage/src/sql/admin.rs:85`, `qid-storage/src/sql/admin.rs:98`; schema `qid-storage/migrations/20250626000001_admin_tables.sql:22` |
| `consume_admin_approval_if_unconsumed` - `AdminApproval` | tenant (`tenant_id`) in the record; the write is not tenant-filtered | record `id` | `consumed` (one-shot) | File: an unknown ID or an already consumed approval returns `Ok(false)` without a write; an unconsumed approval is marked consumed and saved before returning `Ok(true)` (`qid-storage/src/file/admin.rs:70-79`). SQL: `UPDATE ... WHERE id = ? AND consumed = 0` and the affected-row count answers the boolean, so an unknown ID and an already consumed approval are both `Ok(false)` (`qid-storage/src/sql/admin.rs:106`, `qid-storage/src/sql/admin.rs:111`). Both agree. | file `qid-storage/src/file/admin.rs:70-79`; sql `qid-storage/src/sql/admin.rs:111` |

Call-site review at commit `76c706a997c7154064f020245be3b6d2a6bf6cc5`: both live authorization paths resolve the approval by ID and check `approval.tenant_id` against the authenticated admin before consumption (`qid-admin/src/authz.rs:524`, `qid-admin/src/authz.rs:599`, `qid-admin/src/authz.rs:620-628`). The `AdminRepository` contract exposes get/store/consume but no update/delete (`qid-storage/src/traits.rs:932-940`); both stores reject duplicate approval IDs (`qid-storage/src/file/admin.rs:62-72`, `qid-storage/src/sql/admin.rs:83-111`), and consumption changes only `consumed` (`qid-storage/src/file/admin.rs:70-79`, `qid-storage/src/sql/admin.rs:83-111`). No tenant-reassignment path was identified for this ID-only one-shot write.

## audit

Model types: `AuditEvent`, `AuditRetentionConfig`. Audit records are
realm-scoped but not tenant-scoped: `realm_id` is optional and `None` denotes
the global stream (`qid-storage/src/file/audit.rs:13`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `append_audit_event` - `AuditEvent` | realm (`realm_id`, `None` = global stream); internal record, not tenant-scoped | globally unique event `id` | none, append-only; chain hashes are derived on append | File: any existing ID is refused with `Conflict` under the exclusive write lock. SQL: a stream-keyed lock-row upsert, leaf lookup and event insert share one transaction, serializing appends including the empty-stream case; the lock update holds a constant sentinel rather than an ever-increasing counter. Audit queries use SQLx's numbered `$n` parameters for SQLite/PostgreSQL. Duplicate IDs still become `Conflict`; both preserve incumbent history. | file `qid-storage/src/file/audit.rs:9`, `qid-storage/src/file/audit.rs:14`; sql `qid-storage/src/sql/audit.rs:11`, `qid-storage/src/sql/audit.rs:16-45`; lock table `qid-storage/migrations/20261104000001_audit_chain_write_locks.sql:1`; event schema `qid-storage/migrations/20250101000001_initial_schema.sql:72` |
| `set_audit_retention_config` - `AuditRetentionConfig` | stream (`realm_id`; `None` = global, every `Some` = a distinct realm) | the retention key, `global` or `realm:<id>` (`qid-storage/src/domain/mod.rs`); legacy File/SQL keys are rebuilt from stored `realm_id` | `retention_days`, `legal_hold`, `updated_by`, `reason`, `updated_at` | File: overwrite of the map entry, no error (`qid-storage/src/file/audit.rs:71`). SQL: `ON CONFLICT(stream_id) DO UPDATE`, an upsert that never errors (`qid-storage/src/sql/audit.rs:101`). Both replace. | file `qid-storage/src/file/audit.rs:69`, `qid-storage/src/file/audit.rs:71`; sql `qid-storage/src/sql/audit.rs:101`, `qid-storage/src/sql/audit.rs:103` |

Retention stream keys use `global` for `None` and `realm:<id>` for every
`Some(realm_id)`, including `__global__`. File open and SQL migration
`20261030000001_audit_retention_stream_identity.sql` rebuild legacy keys from
each stored record's `realm_id`, preserving its configuration fields. File
open refuses duplicate records for the same derived stream without rewriting
the store. The SQL migration stages rows before transactional replacement to
avoid collisions between new and old key strings. Neither migration can recover
configuration values already overwritten by the old sentinel alias.

## ciam

Model types: `CiamConsentGrant`, `CiamVerificationChallengeRecord`,
`CiamIdentityLink`, `PasswordResetToken`, `CiamProgressiveProfile`, `Attestation`,
`AgentEnrollment`.

`put_ciam_attestation` atomically replaces one proofing snapshot per existing
user in the exact realm. Only a trusted caller that has verified the evidence
may supply the snapshot and clock. Claims are separate from editable profiles;
`time` is reserved for the verification timestamp. `current_ciam_attestation`
requires the same account and `verified_at <= now < expires_at` (epoch seconds).
It does not authorize disclosure. `revoke_ciam_attestation` removes only the
matching binding; deleting its user or realm also removes it. Put and explicit
revoke (even if already absent) commit together with a fresh audit event from
the trusted administrator caller. It must name a nonblank actor, the exact realm,
`user` and account ID, and `ciam.attestation.put` or `ciam.attestation.revoke`
respectively. Duplicate event IDs abort the write. Keep claims out of the audit.
The [admin API](http-api.md#ciam-proofing-snapshots) supplies the snapshot and
server clock; it does not grant disclosure. Scheduled `push-cleanup` reclaims
expired snapshots in bounded expiry order.

`put_aauth_agent_enrollment` insert-or-replaces one agent enrollment per
`(realm_id, person_server_issuer, agent_id)` binding for an existing user in
the exact realm; the file key length-prefixes each scope so delimiter-bearing
components cannot alias. `aauth_agent_enrollment` returns the stored record
including revocation state, and `list_aauth_agent_enrollments` returns one
user's enrollments under an issuer in `agent_id` order; the caller decides
usability via `is_usable_at`. `revoke_aauth_agent_enrollment` records
`revoked_at` and returns true, keeps the earlier timestamp on repeat, and
returns false for an unknown binding. Deleting the bound user or realm also
removes its enrollments (file: same `remove_auth_state` path as attestations;
SQL: `ON DELETE CASCADE` foreign keys, like `ciam_attestations`). Put and
revoke (even for an unknown binding) commit together with a fresh audit event
naming `aauth.agent_enrollment.put` or `aauth.agent_enrollment.revoke`.
Scheduled `push-cleanup` reclaims expired enrollments, revoked or not, in
bounded expiry order.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_ciam_consent_grant` - `CiamConsentGrant` | realm + user (`realm_id`, `user_id`) | `client_id` inside that owner | granted claims, terms version, `revoked` | File: an incumbent with the same ID but another `(realm, user, client)` binding is refused with `Conflict` under the exclusive write lock; the same binding overwrites (`qid-storage/src/file/ciam.rs:11`). SQL: `ON CONFLICT(id) DO UPDATE ... WHERE` the same `(realm, user, client)` binding, so a different binding updates no row and `ensure_upsert_applied` returns `Conflict` (`qid-storage/src/sql/ciam.rs:12`, `qid-storage/src/sql/ciam.rs:13`, `qid-storage/src/sql/ciam.rs:26`). Both refuse a foreign binding with `Conflict`. | file `qid-storage/src/file/ciam.rs:11`; sql `qid-storage/src/sql/ciam.rs:12`, `qid-storage/src/sql/ciam.rs:26` |
| `revoke_ciam_consent_grant` - `CiamConsentGrant` | realm + user (`realm_id`, `user_id`) in the record; the write is not realm-filtered | record `id` | `revoked` | Both: an unknown ID is a silent `Ok` no-op that creates nothing; revoking an existing grant sets `revoked = true`, and repeated revocation succeeds with the incumbent still revoked. File checks under the exclusive write lock (`qid-storage/src/file/ciam.rs:48`). SQL is the static `UPDATE ciam_consent_grants SET revoked = 1 WHERE id = ?` where no affected row is not an error (`qid-storage/src/sql/ciam.rs:60`). Contract: `qid-storage/src/traits.rs:480`. | file `qid-storage/src/file/ciam.rs:48`; sql `qid-storage/src/sql/ciam.rs:60`; contract `qid-storage/src/traits.rs:480` |
| `store_ciam_verification_challenge` - `CiamVerificationChallengeRecord` | realm (`realm_id`) | globally unique record `id` | none on creation; later attempt/confirmation/redemption operations change attempts and may consume | File: duplicate IDs are refused with `Conflict` under the exclusive write lock (`qid-storage/src/file/ciam.rs:67`, `qid-storage/src/file/ciam.rs:71`). SQL: `ON CONFLICT(id) DO NOTHING` plus `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/ciam.rs:75`, `qid-storage/src/sql/ciam.rs:90`). Both same-realm and cross-realm collisions preserve the incumbent challenge and its consumed state. | file `qid-storage/src/file/ciam.rs:67`, `qid-storage/src/file/ciam.rs:71`; sql `qid-storage/src/sql/ciam.rs:75`, `qid-storage/src/sql/ciam.rs:90`; schema `qid-storage/migrations/20250618000029_ciam_records.sql:16` |
| `attempt_ciam_verification_challenge` - `CiamVerificationChallengeRecord` | realm (`realm_id`) | challenge record `id` | `attempt_count`, `consumed_at_epoch_seconds` | File: under the exclusive write lock, missing or foreign IDs return `NotFound`; the exact stored code hash, unconsumed state, inclusive expiry and attempt limit are checked before mutation (`qid-storage/src/file/ciam.rs:108-141`). A valid attempt increments the count and a verified attempt consumes. Immediate mode holds the save/store locks through persistence and restores the prior in-memory challenge if the write returns an error; injected pre-rename rollback, cancellation and Interval dirty-state cases are covered by `qid-storage/src/file/persistence_tests/`. SQL: one atomic `UPDATE` predicates on realm, ID, expected hash, unconsumed state, expiry and attempt limit; a zero-row result is classified as `NotFound` for missing/foreign IDs and `Conflict` otherwise (`qid-storage/src/sql/ciam.rs:115-137`). An aborted SQLite update leaves the stored row unchanged. | file `qid-storage/src/file/ciam.rs:108-141`; sql `qid-storage/src/sql/ciam.rs:115-137`; contract `qid-storage/src/traits.rs:563` |
| `confirm_ciam_email_verification` - `CiamVerificationChallengeRecord` and `User` | realm + user (`realm_id`, `user_id`) | challenge record `id` | `attempt_count`, `consumed_at_epoch_seconds`, user's `email_verified` | File: the save lock and exclusive store lock bind the challenge to the realm/user, email-verification purpose and the user's current stored address; an eligible attempt increments durably, a match consumes and verifies that address atomically, and persistence failure rolls both records back (`qid-storage/src/file/ciam.rs:162-185`, `qid-storage/src/file/ciam.rs:195-229`). SQL: a transaction's conditional challenge `UPDATE ... RETURNING` includes realm, ID, user, purpose, active-state and limit predicates plus an `EXISTS` check for the current user's realm/address; a wrong code commits only the bounded attempt, while a match verifies the same current address and consumes in the transaction (`qid-storage/src/sql/ciam.rs:169-204`). Ineligible, foreign or stale-owner challenges return false without mutation; an eligible code mismatch still records its bounded attempt. Both backends keep the challenge and user change atomic. | file `qid-storage/src/file/ciam.rs:162-185`, `qid-storage/src/file/ciam.rs:195-229`; sql `qid-storage/src/sql/ciam.rs:169-204`; contract `qid-storage/src/traits.rs:578` |
| `try_issue_email_challenge` - `CiamVerificationChallengeRecord` | realm + user (`realm_id`, `user_id`); `purpose` partitions the rolling quota | globally unique challenge record `id` | none on admission; starts with zero attempts and no consumption, which later lifecycle operations may change | File: under the save and exclusive store locks, rejects a duplicate ID with `Conflict`, requires the current user in the challenge realm with the exact address and purpose-appropriate verification state, and counts every challenge of that purpose inside the rolling window. `true` persists the fresh challenge; quota or owner ineligibility returns false without insertion; persistence errors roll back (`qid-storage/src/file/ciam.rs:239`, `qid-storage/src/file/ciam.rs:251-276`, `qid-storage/src/file/ciam.rs:279-292`). SQL: serializes admission with SQLite `BEGIN IMMEDIATE` or a PostgreSQL purpose-bound advisory transaction lock, rejects duplicate IDs, locks/checks the user, and conditionally inserts only below quota; `true` inserts, false suppresses, and duplicate IDs conflict (`qid-storage/src/sql/ciam.rs:208`, `qid-storage/src/sql/ciam.rs:217-269`, `qid-storage/src/sql/ciam.rs:276-284`). | file `qid-storage/src/file/ciam.rs:251-292`; sql `qid-storage/src/sql/ciam.rs:217-284`; contract `qid-storage/src/traits.rs:587-602` |
| `redeem_email_magic_link_challenge` - `CiamVerificationChallengeRecord` and `User` | realm + user (`realm_id`, `user_id`) | challenge record `id` | `attempt_count`, `consumed_at_epoch_seconds` | File: under the save and exclusive store locks, redemption requires the realm, email/magic-link purpose, active time/attempt bounds and the user's current verified address; malformed or wrong binding proofs do not spend attempts, a bound token mismatch increments durably, and a match increments, consumes once and returns the bound user only after persistence (`qid-storage/src/file/ciam.rs:315-365`). SQL: a transaction locks/updates the realm-scoped challenge without spending an attempt, locks and rechecks the current owner, rejects invalid binding proofs without writing, then atomically records the attempt and consumes a match before returning the user (`qid-storage/src/sql/ciam.rs:298-347`). Foreign, stale, expired, unverified or exhausted challenges return no user without mutation. | file `qid-storage/src/file/ciam.rs:315-365`; sql `qid-storage/src/sql/ciam.rs:298-347`; contract `qid-storage/src/traits.rs:618` |
| `store_ciam_identity_link` - `CiamIdentityLink` | realm + user (`realm_id`, `user_id`) | `(realm_id, provider, external_subject)` among verified links (partial unique index `qid-storage/migrations/20250630000010_ciam_verified_identity_subjects.sql:4`) | `external_email`, profile, `linked_at`, `verified` | File: a second verified link for the same subject is rejected with `BadRequest` under the exclusive write lock (`qid-storage/src/file/ciam.rs:394-405`). SQL: the partial unique index is authoritative; unique-violation errors for verified submissions map to the same `BadRequest` (`qid-storage/src/sql/ciam.rs:393-402`), including concurrent writes. Both allow unverified duplicate subjects, reject an existing ID with a changed owner/identity key as `Conflict` (`qid-storage/src/domain/mod.rs:81-98`), and prevent verified state from reverting. | file `qid-storage/src/file/ciam.rs:394-405`; sql `qid-storage/src/sql/ciam.rs:393-405`; schema `qid-storage/migrations/20250630000010_ciam_verified_identity_subjects.sql:4` |
| `delete_ciam_identity_link` (delete) | realm (`realm_id`) | record `id` | none, removal | File: under the exclusive store lock, only the record with the matching ID and realm is removed; a missing or foreign-realm link is a silent no-op (`qid-storage/src/file/ciam.rs::delete_ciam_identity_link`). SQL: `DELETE ... WHERE realm_id = ? AND id = ?` and a missing link is a silent no-op (`qid-storage/src/sql/ciam.rs:245`). Both are realm-scoped. | file `qid-storage/src/file/ciam.rs::delete_ciam_identity_link`; sql `qid-storage/src/sql/ciam.rs:245` |
| `store_password_reset_token` - `PasswordResetToken` | realm + user (`realm_id`, `user_id`) carried by the record | globally unique record `id` | none; token identity and context are immutable; consumption changes only through a one-shot operation | File validates token fields and refuses duplicate IDs under the exclusive store lock, but does not resolve the realm or user, so orphan owners are accepted. Immediate mode holds `save_lock` then the store write lock through persistence; a pre-rename persistence error removes the tentative insert, and caller cancellation cannot abandon the task. Interval mode marks the Store dirty. SQL uses `ON CONFLICT(id) DO NOTHING` plus `ensure_upsert_applied` for duplicate IDs; separate foreign keys to `realms(id)` and `users(id)` reject missing references as `Storage`, but do not enforce that the user belongs to the token realm. Both reject same- and cross-realm duplicate IDs with `Conflict` and preserve the incumbent. | file `qid-storage/src/file/ciam.rs:473-478`, `qid-storage/src/file/ciam.rs:676-741`, tests `qid-storage/src/file/persistence_tests/credential_lifecycle.rs`; sql `qid-storage/src/sql/ciam.rs:463-483`; schema `qid-storage/migrations/20250618000029_ciam_records.sql:31-44`; mapping `qid-storage/src/sql/row.rs:10-14`; contract `qid-storage/tests/support/contracts/ciam.rs:380` |
| `try_issue_password_reset_token` - `PasswordResetToken` | realm + user (`realm_id`, `user_id`) | globally unique record `id` | insert only; creation time and policy are server-authored | File checks the rolling budget and duplicate ID under the exclusive storage lock. It does not resolve the referenced realm or user, matching the request-time route lookup but differing from SQL's foreign keys (which reject missing IDs, not a user/realm mismatch). In Immediate mode it persists while holding `save_lock` and the Store lock, removing a tentative insertion on pre-rename error; caller cancellation does not abandon the commit/rollback task. Interval mode marks the Store dirty. SQL: SQLite `BEGIN IMMEDIATE` or a PostgreSQL transaction advisory lock serializes per-account issuance, then a conditional insert uses the existing realm/user/creation index. All records since the window start count regardless of delivery, expiry or consumption. `true` inserts and `false` suppresses with no write. A duplicate ID is `Conflict` in File; SQL deliberately attempts the insert even over budget, so duplicate collisions map to `Storage`. The shared validator bounds timestamps before SQL casts. | file `qid-storage/src/file/ciam.rs:480-490`, `qid-storage/src/file/ciam.rs:676-741`, tests `qid-storage/src/file/persistence_tests/credential_lifecycle.rs`; sql `qid-storage/src/sql/ciam.rs:485-539`; shared bound `qid-storage/src/domain/mod.rs:138-160`; tests `qid-storage/tests/password_reset.rs:360-568` |
| `consume_password_reset_token` - `PasswordResetToken` | realm + user (`realm_id`, `user_id`) in the record; the write is not realm-filtered | record `id` | `consumed_at_epoch_seconds` (one-shot) | Both: an unknown ID is `NotFound`; an already consumed token is `Conflict`; rejected calls leave the incumbent unchanged. File checks and marks the token under the Store write lock. Immediate mode holds `save_lock` and restores `consumed_at_epoch_seconds` on pre-rename persistence failure; cancellation cannot abandon the task. Interval mode marks the Store dirty. SQL uses a static atomic `UPDATE ... WHERE id = ? AND consumed_at_epoch_seconds IS NULL`; after zero rows, an existence lookup distinguishes `NotFound` from `Conflict`. | file `qid-storage/src/file/ciam.rs:498-536`, `qid-storage/src/file/ciam.rs:726-741`, tests `qid-storage/src/file/persistence_tests/credential_lifecycle.rs`; sql `qid-storage/src/sql/ciam.rs:541-567`; SQL mapping `qid-storage/src/sql/row.rs:10`; contract `qid-storage/tests/support/contracts/ciam.rs:380` |
| `replace_password_with_reset_token` - `PasswordResetToken` | realm + user (`realm_id`, `user_id`); the token and credential must name the same realm and user | reset-token record `id` | credential hash and algorithm, and token `consumed_at_epoch_seconds` | Both reject missing IDs as `NotFound`, owner mismatch as `BadRequest`, consumed tokens as `Conflict`, and expired, wrong-device or wrong-hash tokens as `BadRequest`. File validates through `validate_password_reset`; in Immediate mode it holds the save/store locks across persistence and rolls back both fields on pre-rename write failure, and caller cancellation cannot abandon the commit/rollback task. Interval mode keeps both changes dirty together. SQL claims the token and upserts the credential in one transaction; the rollback-trigger test proves both writes roll back together. Hash-timing detail: File validation and SQL's zero-row refusal path use `constant_time_eq`, but the successful SQL claim predicate compares `token_hash = ?` in the database, so constant-time parity for that path is not established. | file `qid-storage/src/file/ciam.rs:538-583`, inner mutation `qid-storage/src/file/ciam.rs:743-802`, shared persistence `qid-storage/src/file/ciam.rs:726-741`; sql `qid-storage/src/sql/ciam.rs:569-628`; validator `qid-storage/src/domain/mod.rs:103-136`; tests `qid-storage/tests/password_reset.rs:81-344`, `qid-storage/src/file/persistence_tests/credential_lifecycle.rs:143` |
| `store_ciam_progressive_profile` - `CiamProgressiveProfile` | realm + user (`realm_id`, `user_id`); the file key length-prefixes `realm_id` before appending `user_id` (`qid-storage/src/file/mod.rs:56-59`) | record `id`, unique per `(realm, user)` (`qid-storage/migrations/20250625000001_ciam_profiles.sql:11-12`) | `profile_json`, `passwordless_migrated_at`, `updated_at` | File: same-owner/same-ID writes replace mutable fields; changing the ID or owner binding is `Conflict`. A fresh owner key cannot claim an ID already held elsewhere. File deliberately preserves legacy snapshots with duplicate IDs across owners: an existing owner can continue updating its incumbent with the same ID, but SQL primary keys cannot represent that state (`qid-storage/src/file/ciam.rs:602-626`). SQL: `ON CONFLICT(id) DO UPDATE ... WHERE` realm and user match, so a foreign binding updates no row and `ensure_upsert_applied` returns `Conflict`; the `(realm, user)` unique index also protects the owner key. Both refuse new foreign bindings. Shared owner-conflict and colon-key tests pass for File and SQL. | file `qid-storage/src/file/ciam.rs:595-630`, `qid-storage/src/file/ciam.rs:602-626`, key `qid-storage/src/file/mod.rs:56-59`; sql `qid-storage/src/sql/ciam.rs:646-675`, schema `qid-storage/migrations/20250625000001_ciam_profiles.sql:1-12`; tests `qid-storage/tests/support/contracts/ciam.rs:180`, `qid-storage/tests/ownership_contract.rs:26-31`, `qid-storage/tests/sql_repository/ciam.rs:736` |
| `delete_ciam_progressive_profile` (delete) | realm + user (`realm_id`, `user_id`); the file key length-prefixes `realm_id` before appending `user_id` (`qid-storage/src/file/mod.rs:56-59`) | `(realm_id, user_id)` | none, removal | File removes the scoped key; a missing profile is a silent no-op. SQL uses `DELETE ... WHERE realm_id = ? AND user_id = ?`; a missing profile is also a silent no-op. Both are realm- and user-scoped. | file `qid-storage/src/file/ciam.rs:632-642`, key `qid-storage/src/file/mod.rs:56-59`; sql `qid-storage/src/sql/ciam.rs:677-689` |

Call-site review: CIAM routes expose consent evaluation/grant and a read-only privacy dashboard; there is no consent-revoke route. The grant handler binds the path realm, authenticated user and live registration before calling `store_ciam_consent_grant`; `revoke_ciam_consent_grant` has no in-workspace production caller. Public email verification uses `confirm_ciam_email_verification` (`qid-resource/src/ciam/verification.rs:222`); the standalone `attempt_ciam_verification_challenge` has no in-workspace production caller. Its File Immediate path restores the prior in-memory challenge when persistence returns an error, covered by the pre-rename failure test; caller cancellation completes persistence, and Interval mode marks the challenge dirty until flush. Public password-reset consume uses `replace_password_with_reset_token` with realm, token hash, device and credential bindings (`qid-resource/src/lib.rs:298-304`, `qid-resource/src/ciam/auth.rs:252-300`); the standalone `consume_password_reset_token` has no in-workspace production caller.

## client

Model type: `Client`. The owner is the realm; the client ID names one client
inside a realm (`UNIQUE(realm_id, client_id)`,
`qid-storage/migrations/20250101000001_initial_schema.sql:52`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement source |
|---|---|---|---|---|---|
| `create_client` - `Client` | realm (`realm_id`) | record `id` and `client_id` (unique per realm) | redirect URIs, grant types, secret hash, mTLS thumbprints, jwks, contacts, metadata including `require_pushed_authorization_requests` | File checks duplicate record ID before `(realm, client_id)` under the exclusive write lock, using the same identity validation for metered and unmetered creation; either collision returns `Conflict` before insertion or save (`qid-storage/src/file/client.rs`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:58-66`). SQL: `INSERT ... ON CONFLICT DO NOTHING` relies on the primary key and per-realm client ID constraint; when no row is inserted, a realm/client-ID lookup chooses a client-ID or record-ID `Conflict` message (`qid-storage/src/sql/client.rs`). The shared File/SQLite contract verifies duplicate realm/client ID and reused record-ID conflicts, full incumbent preservation, and that the same client ID is allowed in another realm (`qid-storage/tests/ownership_contract.rs:41-47`, `qid-storage/tests/support/contracts/clients.rs:12`). Production creation callers include client registration, admin directory, configured clients and the CLI (`qid-oauth/src/endpoints/dcr.rs`, `qid-admin/src/directory.rs:461-486`, `qidd/src/configured_state.rs:173`, `qidc/src/main.rs:612-655`). | file `qid-storage/src/file/client.rs`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:58-66`; sql `qid-storage/src/sql/client.rs`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:43-52`, `qid-storage/migrations/20250703000001_clients_require_par.sql:1`; contract `qid-storage/tests/ownership_contract.rs:41-47`, `qid-storage/tests/support/contracts/clients.rs:12`; callers `qid-oauth/src/endpoints/dcr.rs`, `qid-admin/src/directory.rs:461-486`, `qidd/src/configured_state.rs:173`, `qidc/src/main.rs:612-655` |
| `create_client_with_dcr_iat_use` - DCR token-use counter (only when configured) | realm, verified issuer, and exact verified `jti` in a domain-separated SHA-256 fingerprint; no bearer bytes or raw `jti` stored | `fingerprint` alone; `expires_at` is separate mutable retention metadata holding the max observed valid `exp`, not part of the key | successful registration count shared across all `exp` variants; valid attempts that conflict or hit the quota still retain the max expiry without consuming a registration; a first conflict creates a zero-count row; the row expires at the max observed `exp` and is not decremented when a client is deleted; a missing/blank `jti` with a configured limit is unauthorized; cleanup deletes by current expiry and cannot remove the row before the latest observed `exp` | File looks up by fingerprint (O(1)) with an expiry index (O(log n)) for bounded cleanup, moves the record to the later expiry while preserving count, and maintains index consistency on cleanup/rollback/reopen; any persisted metered write reclaims up to 100 expired counters in the same lock and serialization, while success persists client and count and conflict/exhaustion only retain expiry; SQL upserts max expiry before client insertion and conditional count increment in a savepoint. A conflict or quota exhaustion rolls back only the savepoint and commits retention; an expired token or unexpected error rolls back the entire attempt. Bounded `push-cleanup` removes expired counters independently of clients. | file `qid-storage/src/file/client.rs`, `qid-storage/src/file/mod.rs`; SQL `qid-storage/src/sql/client.rs`; schema `qid-storage/migrations/20261203000001_dcr_initial_access_token_uses.sql`, `qid-storage/migrations/20261204000001_dcr_iat_fingerprint_key.sql`, `qid-storage/migrations/20261205000001_dcr_iat_zero_registration_retention.sql` (fingerprint primary key, indexed expiry, zero-count retention); cleanup `qid-worker/src/cli.rs` |
| `update_client` - `Client` | realm (`realm_id`) | record `id` plus stable `(realm_id, client_id)` binding | client metadata fields including `require_pushed_authorization_requests` | File checks the binding under the exclusive write lock before mutation; matching updates (including identical retries) succeed, mismatches return `Conflict`, and missing records return `NotFound`. SQL restricts the atomic update to matching `id`, `realm_id`, and `client_id`, then distinguishes a mismatch from a missing record. | file `qid-storage/src/file/client.rs`; SQL `qid-storage/src/sql/client.rs`; contract `qid-storage/src/ownership.rs`, `qid-storage/src/traits.rs`; schema `qid-storage/migrations/20250703000001_clients_require_par.sql` |
| `delete_client` (delete) | realm (`realm_id`) | internal client record `id` | none, removal; plus revocation of that registration's refresh families and access tokens and end of its authorization codes, device/CIBA grants and PAR requests | File: under the exclusive write lock, only a matching `(realm_id, id)` removes the registration and, for same-realm records with its public `client_id`, revokes token families/access tokens and marks authorization codes and PAR used and device/CIBA grants consumed; a missing ID or realm mismatch is a no-op leaving them live (`qid-storage/src/file/client.rs`). SQL: one transaction reads the removed registration's public `client_id`, applies those monotonic updates to `token_families`, `access_tokens`, `authorization_codes`, `device_authorization_grants`, `backchannel_authentication_grants` and `par_requests`, then deletes the `clients` row; foreign and missing IDs are silent no-ops (`qid-storage/src/sql/client.rs`). Both keep records for audit and leave other clients, realms and replacement registrations’ grants live. Creation of registered-client codes, families, PAR, device/CIBA and consent grants requires a live match on realm, public ID and internal registration ID. PostgreSQL serializes inserts and deletion with `FOR KEY SHARE` and `FOR UPDATE`, respectively. The shared contract covers public-ID reuse (`qid-storage/tests/ownership_contract.rs:1544,1552,1560`, `qid-storage/tests/support/mod.rs`). | file `qid-storage/src/file/client.rs`; sql `qid-storage/src/sql/client.rs`; trait `qid-storage/src/traits.rs`; contract `qid-storage/tests/ownership_contract.rs:1544,1552,1560`, `qid-storage/tests/support/mod.rs` |

Call-site review at commit `24414a5bce345a2fec01acc84595231431390695`:
DCR metadata updates authenticate the management client for the realm/client,
read the record by `(realm_id, client_id)`, preserve its stable ID and client
ID in the replacement, then call `update_client`
(`qid-oauth/src/endpoints/dcr.rs`). DCR deletion resolves and
reauthenticates the realm, reads by realm/client ID, then calls
`delete_client(realm, id)` (`qid-oauth/src/endpoints/dcr.rs`). The admin
directory delete authorizes the path realm, reads the matching realm/client,
then calls the same realm+ID delete and audits it
(`qid-admin/src/directory.rs:521-553`). Both stores enforce the delete owner
inside the write; the DCR update also enforces its stable identity binding.
These routes use pre-reads for existing response behavior, but no production
client deletion path writes by ID alone. Both stores now classify a record
deleted after authentication as `NotFound`, which the DCR update maps to HTTP
401; the write cannot restore the deleted registration or report an unapplied
update as successful.
Deletion also revokes refresh families and access tokens bound to the removed
registration's public client id in its realm and marks its pending authorization
codes, device/CIBA grants and PAR requests used or consumed, so recreating that
public id cannot revive old credentials or grants; this is enforced inside the
storage write, not by callers.

## credential

Model types: `WebAuthnCredential`, `TotpCredential`. The owner is the user
(`user_id`). WebAuthn has two distinct globally unique identities: qid's record
`id` (the table primary key) and the authenticator's raw `credential_id` (stored
as canonical standard Base64 in SQL). A raw ID cannot be registered under a
second record ID, even for the same user. This prevents ambiguous authenticator
ownership rather than relying on probabilistic ID uniqueness (WebAuthn §7.1
recommends refusing registration of an ID already registered to another user).

Migration `20261105000001_webauthn_credential_id_unique.sql` preflights duplicate
`credential_id` values before adding the portable unique index. On ambiguity it
fails transactionally without changing any credential row or migration ledger.
Inspect with `SELECT credential_id, COUNT(*) FROM credentials_webauthn GROUP BY
credential_id HAVING COUNT(*) > 1;`, then inspect the matching records and users.
An operator must explicitly repair the bindings externally and retry migration;
qid never selects an owner or rewrites/deletes ambiguous legacy records. File
`get_webauthn_credentials` checks all users' raw IDs under the shared read lock;
if any duplicate exists, every such read returns `Conflict` without exposing
credentials or changing the file. Repair remains an explicit external operation.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_webauthn_credential` - `WebAuthnCredential` | user (`user_id`) | record `id` and raw `credential_id`, both globally unique | none on collision; insert only | File: scans all users' credentials for either identity under the exclusive write lock. SQL: primary key plus raw-ID unique index and static `ON CONFLICT DO NOTHING`; `ensure_upsert_applied` turns a zero-row result into `Conflict`. Both refuse either duplicate identity for any user without changing the incumbent. | file `qid-storage/src/file/credential.rs:14-32`; sql `qid-storage/src/sql/credential.rs:20-41`; migration `20261105000001_webauthn_credential_id_unique.sql` |
| `accept_webauthn_credential_counter` - verified assertion | user (`user_id`) + record `id` + raw `credential_id` | sign counter | File: under the write lock, accepts only the exact current credential and advances its counter; counterless 0→0 remains valid only while stored at zero. SQL: one conditional update binds the same identity and counter rule; affected-row count is the decision. Missing, replaced, stale and wrong-owner credentials return false, so authentication stops before session creation. | file `qid-storage/src/file/credential.rs:37-75`; sql `qid-storage/src/sql/credential.rs:43-60`; call site `qid-session/src/api/webauthn.rs:265-310` |
| `delete_webauthn_credential` (delete) | user (`user_id`) | record `id` | none, removal | File: only the specified user's list is modified under the write lock. SQL: `DELETE FROM credentials_webauthn WHERE user_id = ? AND id = ?`. Both silently leave credentials unchanged for a wrong owner or unknown ID. | file `qid-storage/src/file/credential.rs:77-84`; sql `qid-storage/src/sql/credential.rs:109-117` |
| `store_totp_credential` - `TotpCredential` | user (`user_id`) | record `id` | secret, algorithm, digits, period, `enabled`, `created_at`; `last_used_step` is monotonic | File checks the existing owner under the exclusive write lock; same-owner replacement updates credential data and `created_at` while retaining the greater used step. SQL uses a static owner-qualified `ON CONFLICT(id) DO UPDATE`, updates the same fields, and retains the greater `last_used_step` with `CASE`. Both refuse a cross-user ID collision without changing the incumbent; stale replacement cannot reopen an already-consumed step. | file `qid-storage/src/file/credential.rs::store_totp_credential`; sql `qid-storage/src/sql/credential.rs::store_totp_credential` |
| `consume_totp_step` - `TotpCredential` | user (`user_id`) + record `id`, supplied together as the credential identity | record `id` | `last_used_step` (monotonic) | File checks `id`, owner and step under the write lock; a missing ID, wrong owner or non-newer step returns `false` without mutation, otherwise the step is saved. SQL performs one static atomic update qualified by both `user_id` and `id` and the monotonic-step condition; affected-row count decides success. Both refuse wrong-owner, unknown and replayed claims. | file `qid-storage/src/file/credential.rs::consume_totp_step`; sql `qid-storage/src/sql/credential.rs::consume_totp_step` |

Call-site review:
TOTP enrollment checks the browser-session user against the path realm, creates
a server-generated ULID credential ID, and stores the disabled credential;
verification reloads by session user, atomically claims the step with the
credential's user+ID, then stores the enabled snapshot without regressing a later
consumed step (`qid-session/src/totp_api.rs:95-150,153-227`). Authentication also checks the
user's path realm, reads the user-owned credential and claims its step through
the same owner-bound operation (`qid-session/src/totp_api.rs:235-315`). These
routes do not accept a TOTP credential ID from the caller; the historical
cross-owner collision behavior was a storage-contract gap, not a demonstrated
production exploit. Same-ID replacement now rejects a mismatched `user_id`
atomically in both backends while preserving same-owner replacement; the shared
cross-backend contract test checks refusal and verifies every incumbent field
remains unchanged (`qid-storage/tests/support/mod.rs`). WebAuthn registration
binds the session to the same user
and realm before storing; authentication updates counters with both user ID and
credential ID. No production caller of `delete_webauthn_credential` was found
(`qid-session/src/api/webauthn.rs:121-170,296-335,457-492`).

## device

Model type: `Device`. Owner: realm and user (`realm_id`, `user_id`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `register_device` - `Device` | realm + user (`realm_id`, `user_id`) | record `id` | posture, `last_seen_at`, `device_name` | File: a second device that carries a taken record ID is refused with `Conflict` under the store's exclusive write lock (`qid-storage/src/file/device.rs:10`, `qid-storage/src/file/device.rs:13`). SQL: `ON CONFLICT(id) DO NOTHING` and `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/device.rs:12`, `qid-storage/src/sql/device.rs:27`). Both refuse with `Conflict`. | file `qid-storage/src/file/device.rs:10`, `qid-storage/src/file/device.rs:13`; sql `qid-storage/src/sql/device.rs:12`, `qid-storage/src/sql/device.rs:27` |
| `update_device_last_seen` - `Device` | realm + user (`realm_id`, `user_id`) | record `id` | `last_seen_at` only | Both backends retain the greater of the stored and supplied `last_seen_at`; a stale same-owner snapshot cannot move the timestamp backward. Missing IDs and foreign realm/user bindings succeed without changing the incumbent. File checks the owner and applies the maximum under the same exclusive write lock, then saves even on a no-op, preserving its persistence behavior. SQL uses one static max-valued `UPDATE ... WHERE id = ? AND realm_id = ? AND user_id = ?`; no row affected is not an error. | file `qid-storage/src/file/device.rs:37`; sql `qid-storage/src/sql/device.rs:48` |

The public heartbeat route is reachable at `PUT /api/v1/:realm/devices/:device_id/heartbeat` (`qid-resource/src/lib.rs:39-40`). It reads by ID, checks that the record realm matches the path, and requires a session for the record's user. It sets `last_seen_at` on that pre-read `Device` and passes it to the owner-bound write (`qid-resource/src/device.rs:79-105`). The qid-agent CLI likewise passes its pre-read `Device` with the requested timestamp (`qid-agent/src/main.rs:134-145`); it is a local command using the configured repository, not a network route. The storage write atomically enforces the expected ID/realm/user binding rather than relying on either caller's pre-read for enforcement. Both HTTP and qid-agent registration generate IDs with `Ulid::new()` and the stores reject duplicate IDs. This is a contract-consistency improvement, not a demonstrated production exploit; no device-delete/replacement path was found in the call-site review.

The shared `assert_device_heartbeat_ownership` contract runs against isolated File and SQLite repositories in `qid-storage/tests/ownership_contract.rs`: same-owner timestamp updates, same-ID foreign realm and foreign user silent no-ops with the incumbent unchanged, and missing-ID silent no-ops.

## fedcm

Model type: `FedCmIdentity`. Owner: realm (`realm_id`); the record is also
readable by `account_id` inside a realm (`qid-storage/src/file/fedcm.rs:25`),
but the table declares no uniqueness on `account_id`
(`qid-storage/migrations/20250101000001_initial_schema.sql:230`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_fedcm_identity` - `FedCmIdentity` | realm (`realm_id`) | record `id` | email, name, given name, picture URL, approved clients | File: a second identity that carries a taken record ID is refused with `Conflict` under the store's exclusive write lock (`qid-storage/src/file/fedcm.rs:10`, `qid-storage/src/file/fedcm.rs:13`). SQL: `ON CONFLICT(id) DO NOTHING` and `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/fedcm.rs:9`, `qid-storage/src/sql/fedcm.rs:22`). Both refuse with `Conflict`. | file `qid-storage/src/file/fedcm.rs:10`, `qid-storage/src/file/fedcm.rs:13`; sql `qid-storage/src/sql/fedcm.rs:9`, `qid-storage/src/sql/fedcm.rs:22` |
| `delete_fedcm_identity` (delete) | realm (`realm_id`) in the record; the write is not realm-filtered | record `id` | none, removal | File: the identity is removed by ID and a missing identity is a silent no-op (`qid-storage/src/file/fedcm.rs:33`). SQL: `DELETE FROM fedcm_identities WHERE id = ?` and a missing identity is a silent no-op (`qid-storage/src/sql/fedcm.rs:41`). Both delete by ID only, so an identity of another realm is removed as well. | file `qid-storage/src/file/fedcm.rs:33`; sql `qid-storage/src/sql/fedcm.rs:41` |

Call-site review at commit `ddee7abe39e4`: the FedCM router exposes account listing, identity creation and token generation, but no delete route (`qid-resource/src/lib.rs:70-95`). The creation handler requires FedCM to be enabled and a session bound to the path realm/account, then assigns the identity ID with `Ulid::new()` before storing it (`qid-resource/src/fedcm.rs:82-106`). A workspace call-site search found no production caller of `delete_fedcm_identity`; this ID-only operation is not currently reachable through the product API. Defer a delete-contract change until an authorized deletion path is introduced.

## iga

Model types: `IgaEntitlementRecord`, `IgaAccessPackageRecord`,
`IgaAccessRequestRecord`, `IgaApprovalRecord`, `IgaAccessGrantRecord`,
`IgaJitPrivilegeGrantRecord`, `IgaAccessReviewCampaignRecord`,
`IgaAccessReviewDecisionRecord`, `IgaCertificationRecord`, `IgaFindingRecord`.
The owner is the tenant (`tenant_id`). Entitlements and access packages are
keyed by `(tenant_id, id)`. File uses the length-prefixed `scoped_record_key`
encoding (`qid-storage/src/file/mod.rs`), so colons in either component do not
alias another owner. On open, File rebuilds legacy keys from the records' tenant
and ID bindings, preserving their contents. Duplicate bindings refuse the open
without rewriting the store; no row is chosen or discarded. Same-owner writes
still replace only that pair, and deletes remain tenant-scoped. SQL uses the
composite primary keys in
`qid-storage/migrations/20250618000019_iga_entitlements.sql:10` and
`qid-storage/migrations/20250618000021_iga_access_packages.sql:10`. The other
IGA tables declare `id` alone as the primary key
(`qid-storage/migrations/20250618000017_iga_records.sql:2`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_iga_entitlement` - `IgaEntitlementRecord` | tenant (`tenant_id`) | `(tenant_id, id)` | display name, owner, risk level, conflicting entitlements, max duration, `active` | File: overwrite of the tenant-scoped map entry, no error (`qid-storage/src/file/iga.rs:10`). SQL: `ON CONFLICT(tenant_id, id) DO UPDATE`, an upsert that never errors (`qid-storage/src/sql/iga.rs:10`). Both end with the incoming values. | file `qid-storage/src/file/iga.rs:10`; sql `qid-storage/src/sql/iga.rs:10` |
| `store_iga_access_package` - `IgaAccessPackageRecord` | tenant (`tenant_id`) | `(tenant_id, id)` | display name, owner, entitlement IDs, approval policy, max duration, `active` | File: overwrite of the tenant-scoped map entry, no error (`qid-storage/src/file/iga.rs:42`). SQL: `ON CONFLICT(tenant_id, id) DO UPDATE`, an upsert that never errors (`qid-storage/src/sql/iga.rs:49`). Both end with the incoming values. | file `qid-storage/src/file/iga.rs:42`; sql `qid-storage/src/sql/iga.rs:49` |
| `store_iga_access_request` - `IgaAccessRequestRecord` | tenant (`tenant_id`) | globally unique record `id` | subject, entitlement, reason, status, approval steps, violations, package membership, expiry | File: duplicate IDs return `Conflict` under the exclusive write lock without replacing the incumbent (`qid-storage/src/file/iga.rs:77`, `qid-storage/src/file/iga.rs:78`). SQL: static `ON CONFLICT(id) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/iga.rs:91`, `qid-storage/src/sql/iga.rs:107`). Both reject same-tenant and cross-tenant collisions, preserving the lifecycle record. | file `qid-storage/src/file/iga.rs:77`, `qid-storage/src/file/iga.rs:78`; sql `qid-storage/src/sql/iga.rs:91`, `qid-storage/src/sql/iga.rs:107` |
| `update_iga_access_request_status` - `IgaAccessRequestRecord` | tenant (`tenant_id`) | record `id` | status | File: the status is changed only when the record's tenant matches; otherwise a silent no-op (`qid-storage/src/file/iga.rs:110`, `qid-storage/src/file/iga.rs:111`). SQL: `UPDATE ... WHERE tenant_id = ? AND id = ?`; no row affected is not an error (`qid-storage/src/sql/iga.rs:135`). Both are tenant-scoped silent no-ops. | file `qid-storage/src/file/iga.rs:110`; sql `qid-storage/src/sql/iga.rs:135` |
| `store_iga_approval` - `IgaApprovalRecord` | tenant (`tenant_id`) | globally unique record `id` | request, approver, decision, approval time, expiry, reason; immutable evidence | File: duplicate IDs return `Conflict` under the exclusive write lock without replacing the incumbent (`qid-storage/src/file/iga.rs:141`, `qid-storage/src/file/iga.rs:142`). SQL: static `ON CONFLICT(id) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/iga.rs:162`, `qid-storage/src/sql/iga.rs:175`). Both reject same-tenant and cross-tenant collisions, preserving the immutable approval. | file `qid-storage/src/file/iga.rs:141`, `qid-storage/src/file/iga.rs:142`; sql `qid-storage/src/sql/iga.rs:162`, `qid-storage/src/sql/iga.rs:175` |
| `store_iga_access_grant` - `IgaAccessGrantRecord` | tenant (`tenant_id`) | globally unique record `id` | request, subject, entitlement, expiry, approval IDs, `revoked` | File: duplicate IDs return `Conflict` under the exclusive write lock without replacing the incumbent (`qid-storage/src/file/iga.rs:176`, `qid-storage/src/file/iga.rs:177`). SQL: static `ON CONFLICT(id) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/iga.rs:200`, `qid-storage/src/sql/iga.rs:214`). Both reject same-tenant and cross-tenant collisions; a duplicate store cannot undo revocation. | file `qid-storage/src/file/iga.rs:176`, `qid-storage/src/file/iga.rs:177`; sql `qid-storage/src/sql/iga.rs:200`, `qid-storage/src/sql/iga.rs:214` |
| `revoke_iga_access_grant` - `IgaAccessGrantRecord` | tenant (`tenant_id`) | record `id` | `revoked` | File: the grant is revoked only when its tenant matches, and an unknown grant or a grant of another tenant is a silent no-op (`qid-storage/src/file/iga.rs:233`, `qid-storage/src/file/iga.rs:236`). SQL: `UPDATE iga_access_grants SET revoked = 1 WHERE id = ? AND tenant_id = ?` and no affected row is not an error (`qid-storage/src/sql/iga.rs:352`). Both are tenant-scoped silent no-ops. | file `qid-storage/src/file/iga.rs:236`; sql `qid-storage/src/sql/iga.rs:352` |
| `ensure_iga_access_grants` - `IgaAccessGrantRecord` (batch) | tenant (`tenant_id`) | record `id`; the parent is the access request | grant fields of the missing grants | File: a missing parent request is `BadRequest` (`qid-storage/src/file/iga.rs:489`, `qid-storage/src/file/iga.rs:493`); an incumbent grant ID bound to another `(tenant, request, subject, entitlement)` is `BadRequest` (`qid-storage/src/file/iga.rs:506`, `qid-storage/src/file/iga.rs:512`); an already present grant is a no-op, only missing grants are written (`qid-storage/src/file/iga.rs:504`, `qid-storage/src/file/iga.rs:523`). SQL: the same two refusals inside the transaction, a missing parent (`qid-storage/src/sql/iga.rs:247`, `qid-storage/src/sql/iga.rs:248`) and a foreign binding (`qid-storage/src/sql/iga.rs:271`, `qid-storage/src/sql/iga.rs:286`). Both refuse the same cases with `BadRequest`. | file `qid-storage/src/file/iga.rs:506`; sql `qid-storage/src/sql/iga.rs:271`, `qid-storage/src/sql/iga.rs:286` |
| `store_iga_jit_privilege_grant` - `IgaJitPrivilegeGrantRecord` | tenant (`tenant_id`) | globally unique record `id` | `revoked`, `expires_at`, constraints | File: duplicate IDs return `Conflict` under the exclusive write lock without replacing the incumbent (`qid-storage/src/file/iga.rs:248`, `qid-storage/src/file/iga.rs:255`). SQL: static `ON CONFLICT(id) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/iga.rs:367`, `qid-storage/src/sql/iga.rs:383`). Both reject same-tenant and cross-tenant collisions and preserve the incumbent's revoked state. | file `qid-storage/src/file/iga.rs:248`, `qid-storage/src/file/iga.rs:255`; sql `qid-storage/src/sql/iga.rs:367`, `qid-storage/src/sql/iga.rs:383` |
| `revoke_iga_jit_privilege_grant` - `IgaJitPrivilegeGrantRecord` | tenant (`tenant_id`) | record `id` | `revoked` | File: the grant is revoked only when its tenant matches, and an unknown grant or a grant of another tenant is a silent no-op (`qid-storage/src/file/iga.rs:279`, `qid-storage/src/file/iga.rs:282`). SQL: `UPDATE iga_jit_privilege_grants SET revoked = 1 WHERE id = ? AND tenant_id = ?` and no affected row is not an error (`qid-storage/src/sql/iga.rs:413`). Both are tenant-scoped silent no-ops. | file `qid-storage/src/file/iga.rs:282`; sql `qid-storage/src/sql/iga.rs:413` |
| `store_iga_access_review_campaign` - `IgaAccessReviewCampaignRecord` | tenant (`tenant_id`) | globally unique record `id` | status, `due_at` | File: duplicate IDs return `Conflict` under the exclusive write lock without replacing the incumbent (`qid-storage/src/file/iga.rs:286`, `qid-storage/src/file/iga.rs:292`). SQL: static `ON CONFLICT(id) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/iga.rs:433`, `qid-storage/src/sql/iga.rs:445`). Both reject same-tenant and cross-tenant collisions, preserving the closed incumbent. | file `qid-storage/src/file/iga.rs:292`; sql `qid-storage/src/sql/iga.rs:433`, `qid-storage/src/sql/iga.rs:445` |
| `close_iga_access_review_campaign` - `IgaAccessReviewCampaignRecord` | tenant (`tenant_id`) | record `id` | `status` | File: the campaign is closed only when its tenant matches, and an unknown campaign or a campaign of another tenant is `Ok(false)` (`qid-storage/src/file/iga.rs:338`, `qid-storage/src/file/iga.rs:342`, `qid-storage/src/file/iga.rs:347`). SQL: `UPDATE ... WHERE tenant_id = ? AND id = ?` and the affected-row count answers the boolean (`qid-storage/src/sql/iga.rs:477`, `qid-storage/src/sql/iga.rs:484`). Both are tenant-scoped and answer `false` for an unknown campaign. | file `qid-storage/src/file/iga.rs:347`; sql `qid-storage/src/sql/iga.rs:484` |
| `store_iga_access_review_decision` - `IgaAccessReviewDecisionRecord` | tenant (`tenant_id`) | globally unique record `id` | none; review decisions are permanent records | File: duplicate IDs are refused with `Conflict` under the exclusive write lock (`qid-storage/src/file/iga.rs:359`, `qid-storage/src/file/iga.rs:360`). SQL: `ON CONFLICT(id) DO NOTHING` plus `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/iga.rs:493`, `qid-storage/src/sql/iga.rs:506`). Both same-tenant and cross-tenant collisions preserve the incumbent decision. | file `qid-storage/src/file/iga.rs:359`, `qid-storage/src/file/iga.rs:360`; sql `qid-storage/src/sql/iga.rs:493`, `qid-storage/src/sql/iga.rs:506`; schema `qid-storage/migrations/20250618000020_iga_access_review_decisions.sql:2` |
| `store_iga_certification` - `IgaCertificationRecord` | tenant (`tenant_id`) | globally unique record `id` | none; certifications are permanent evidence and decision records | File: duplicate IDs are refused with `Conflict` under the exclusive write lock (`qid-storage/src/file/iga.rs:402`, `qid-storage/src/file/iga.rs:403`). SQL: `ON CONFLICT(id) DO NOTHING` plus `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/iga.rs:537`, `qid-storage/src/sql/iga.rs:553`). Both same-tenant and cross-tenant collisions preserve the incumbent certification. | file `qid-storage/src/file/iga.rs:402`, `qid-storage/src/file/iga.rs:403`; sql `qid-storage/src/sql/iga.rs:537`, `qid-storage/src/sql/iga.rs:553`; schema `qid-storage/migrations/20250618000023_iga_certifications.sql:2` |
| `store_iga_finding` - `IgaFindingRecord` | tenant (`tenant_id`) | globally unique record `id` | `resolved` through the separate `resolve_iga_finding` transition | File: duplicate IDs are refused with `Conflict` under the exclusive write lock (`qid-storage/src/file/iga.rs:441`, `qid-storage/src/file/iga.rs:442`). SQL: `ON CONFLICT(id) DO NOTHING` plus `ensure_upsert_applied` turns a zero-row result into `Conflict` (`qid-storage/src/sql/iga.rs:588`, `qid-storage/src/sql/iga.rs:601`). A duplicate store cannot replace evidence or reset a resolved finding. | file `qid-storage/src/file/iga.rs:441`, `qid-storage/src/file/iga.rs:442`; sql `qid-storage/src/sql/iga.rs:588`, `qid-storage/src/sql/iga.rs:601`; schema `qid-storage/migrations/20250618000024_iga_findings.sql:2` |
| `resolve_iga_finding` - `IgaFindingRecord` | tenant (`tenant_id`) | record `id` | `resolved` | File: the flag is set only when the record's tenant matches, otherwise a silent no-op (`qid-storage/src/file/iga.rs:481`, `qid-storage/src/file/iga.rs:484`). SQL: `UPDATE iga_findings SET resolved = 1 WHERE tenant_id = ? AND id = ?`; no row affected is not an error (`qid-storage/src/sql/iga.rs:642`, `qid-storage/src/sql/iga.rs:643`). Both are tenant-scoped silent no-ops and the transition is monotonic `resolved=false -> true`. | file `qid-storage/src/file/iga.rs:481`; sql `qid-storage/src/sql/iga.rs:642` |
| `delete_iga_entitlement` (delete) | tenant (`tenant_id`) | `(tenant_id, id)` | none, removal | File: the tenant-scoped key is removed; a missing record is a silent no-op (`qid-storage/src/file/iga.rs:34`). SQL: `DELETE ... WHERE tenant_id = ? AND id = ?`; a missing record is a silent no-op (`qid-storage/src/sql/iga.rs:37`). Both refuse to delete another tenant's record. | file `qid-storage/src/file/iga.rs:34`; sql `qid-storage/src/sql/iga.rs:37` |
| `delete_iga_access_package` (delete) | tenant (`tenant_id`) | `(tenant_id, id)` | none, removal | File: the tenant-scoped key is removed (`qid-storage/src/file/iga.rs:69`). SQL: `DELETE ... WHERE tenant_id = ? AND id = ?` (`qid-storage/src/sql/iga.rs:79`). Both refuse to delete another tenant's record. | file `qid-storage/src/file/iga.rs:69`; sql `qid-storage/src/sql/iga.rs:79` |

## oidc_continuation

`OidcAuthorizationContinuation` stores protocol context only, never
authentication or authorization-code authority. Ownership is exact realm + user
+ client; IDs are globally unique. The record carries a nonempty JSON-object
context bounded to 64 KiB and only a SHA-256 browser-binding verifier. Creation
requires trusted server time. Consumption is one-use and requires every owner key,
the browser binding, and `created_at <= now < expires_at`; cleanup is bounded to
1..=1000 expired rows.

| Method - record type | Owner key | Identity key | Mutable fields | Transition rule | Sources |
| --- | --- | --- | --- | --- | --- |
| `create_oidc_continuation` - `OidcAuthorizationContinuation` | realm + user + client | global continuation ID | none | Requires `created_at == now`; any existing ID is `Conflict`. | file `qid-storage/src/file/oidc_continuation.rs:57`; sql `qid-storage/src/sql/oidc_continuation.rs:8`; schema `qid-storage/migrations/20261025000001_oidc_continuations.sql:4` |
| `consume_oidc_continuation` - `OidcAuthorizationContinuation` | realm + user + client | ID + browser-binding verifier | one `consumed_at` | Atomic one-use transition; wrong owner/binding, replay, not-yet-valid or expired records return none. | file `qid-storage/src/file/oidc_continuation.rs:83`; sql `qid-storage/src/sql/oidc_continuation.rs:27`; schema `qid-storage/migrations/20261025000001_oidc_continuations.sql:12` |
| `cleanup_expired_oidc_continuations` - expired protocol context | global maintenance | ID + expiry | removal | Removes only expired rows, at most 1000 per call. | file `qid-storage/src/file/oidc_continuation.rs:125`; sql `qid-storage/src/sql/oidc_continuation.rs:63`; schema `qid-storage/migrations/20261025000001_oidc_continuations.sql:17` |

## policy

Model type: `PolicyBundle`. Owner: realm (`realm_id`); the table also declares
`UNIQUE(realm_id, name)`
(`qid-storage/migrations/20250101000001_initial_schema.sql:263`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_policy_bundle` - `PolicyBundle` | realm (`realm_id`) | record `id` and `(realm_id, name)` | name, `source_hash`, `compiled_json`, version, `active` | File: `insert_new` checks duplicate ID then `(realm, name)` under the exclusive write lock; either collision returns `Conflict` before insertion or save (`qid-storage/src/file/policy.rs:7-10`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:12-20`). SQL: `INSERT ... ON CONFLICT DO NOTHING` covers the primary key and `UNIQUE(realm_id, name)`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/policy.rs:7-29`). The shared File/SQLite contract checks exact replay and both duplicate keys, verifies the incumbent remains unchanged, and confirms same names in another realm and distinct names in the same realm are allowed (`qid-storage/tests/ownership_contract.rs:317-323`, `qid-storage/tests/support/contracts/identity.rs:907`). During startup, `qidd` lists configured bundles by realm and creates only missing ones (`qidd/src/configured_state.rs:193`). | file `qid-storage/src/file/policy.rs:7-10`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:12-20`; sql `qid-storage/src/sql/policy.rs:7-29`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:255-263`; contract `qid-storage/tests/ownership_contract.rs:317-323`, `qid-storage/tests/support/contracts/identity.rs:907`; caller `qidd/src/configured_state.rs:193` |
| `delete_policy_bundle` (delete) | realm (`realm_id`) in the record; the write is not realm-filtered | record `id` | none, removal | File: the bundle is removed by ID and a missing bundle is a silent no-op (`qid-storage/src/file/policy.rs:36-39`). SQL: `DELETE FROM policy_bundles WHERE id = ?` and a missing bundle is a silent no-op (`qid-storage/src/sql/policy.rs:55-61`). Both delete by ID only, so a bundle of another realm is removed as well. | file `qid-storage/src/file/policy.rs:36-39`; sql `qid-storage/src/sql/policy.rs:55-61` |

Call-site review at commit `5fbc0dfd7413beb45569c810575ec58b53fff7a2`: configured policy bundles are listed and created per realm during qidd initialization (`qidd/src/configured_state.rs:193`), and the admin dashboard lists bundles (`qid-admin/src/policy.rs:200`). A workspace call-site search found no production caller of `delete_policy_bundle`; its only non-storage call is the PEP decision unit test (`qid-proxy/src/pep_decision/tests.rs:1096`). The ID-only delete is therefore not an in-workspace production deletion path; defer a realm-bound delete change until product code exposes authorized deletion.

## push

Model: `PushAuthenticatorRecord` is the single persisted lifecycle row for one
registration/authenticator ID; `PushLoginChallenge` is a separate one-use login
challenge. Owners are exact `realm_id` + `user_id`; IDs are immutable and never
upserted. Storage does not verify signatures or deliver notifications. The service
must perform recent account-bound reauthentication, validate the candidate key,
deliver fresh nonces, and verify domain-separated signatures over every immutable
claim before passing a successful transition. Delivery acceptance is never proof.

A pending registration is never login authority. Successful proof atomically
replaces its pending payload with an enrolled authenticator payload in the same row,
removing the registration nonce verifier, expiry and attempt state. The row's global
ID remains reserved after enrollment and one-way revocation. `get_push_registration`
returns pending rows only (including expired/exhausted rows); authenticator get/list
return enrolled rows only (including revoked tombstones). Every read is owner-bound.

A login challenge's `id` is also its unique login-transaction ID; one row is the
authoritative password-login transaction. The service selects one current
authenticator before issuing a challenge and must not create independently
redeemable per-device rows for one password success. Redemption atomically checks
the current authenticator, approval, exclusive expiry, browser-binding verifier and
one-use state. Invalid signatures count against the fixed attempt cap but never
approve. All timestamps are server epoch seconds. Only lowercase hex SHA-256
nonce/browser verifiers are persisted. Debug redacts destinations, key contents
and verifier values; IDs and lifecycle state are not secrets.

File mutations hold the exclusive lock through immediate persistence and roll back
on write failure. SQL uses static owner-checked statements: registration activation
and revocation update the same primary-key row; login mutations lock the enrolled
authenticator before the challenge, serializing decisions and redemption with
revocation. User/realm deletion removes owned push state in both backends.

| Method - record type | Owner key | Identity key | Mutable fields | Transition rule | Sources |
| --- | --- | --- | --- | --- | --- |
| `try_issue_push_registration` - pending lifecycle | realm + user | global registration/authenticator ID | none | Requires a current account and explicit validated issuance budget; any existing ID is `Conflict`. | file `qid-storage/src/file/push.rs:297`; sql `qid-storage/src/sql/push.rs:296` |
| `get_push_registration` - pending lifecycle | realm + user | ID | none | Returns pending only; expired/exhausted state remains non-authoritative. | file `qid-storage/src/file/push.rs:90`; sql `qid-storage/src/sql/push.rs:142` |
| `attempt_push_registration` - lifecycle row | realm + user | ID + candidate destination/key + nonce verifier + expiry/cap | bounded attempts; pending-to-enrolled replacement | Exact immutable snapshot required; only verified, unexpired proof enrolls. | file `qid-storage/src/file/push.rs:109`; sql `qid-storage/src/sql/push.rs:156` |
| `get_push_authenticator` / `list_push_authenticators` - enrolled rows | realm + user | global authenticator ID | none | Enrolled rows only, including revoked tombstones; pending rows return none. | file `qid-storage/src/file/push.rs:137`, `qid-storage/src/file/push.rs:155`; sql `qid-storage/src/sql/push.rs:177`, `qid-storage/src/sql/push.rs:188` |
| `revoke_push_authenticator` - enrolled row | realm + user | global authenticator ID | one `revoked_at` | One-way revocation; missing, foreign, pending or already revoked rows return false. | file `qid-storage/src/file/push.rs:173`; sql `qid-storage/src/sql/push.rs:203` |
| `try_issue_push_login` / `get_push_login` - `PushLoginChallenge` | realm + user | global challenge/transaction ID + authenticator + purpose + verifiers + expiry/cap | none | Requires the current authenticator and explicit validated issuance budget; duplicate IDs are `Conflict`. | file `qid-storage/src/file/push.rs:346`, `qid-storage/src/file/push.rs:202`; sql `qid-storage/src/sql/push.rs:363`, `qid-storage/src/sql/push.rs:222` |
| `attempt_push_login` - `PushLoginChallenge` | realm + user | all immutable challenge bindings | bounded attempts; one approve/deny decision | Rechecks current registration; bad signatures count, one verified decision is terminal. | file `qid-storage/src/file/push.rs:221`; sql `qid-storage/src/sql/push.rs:233` |
| `redeem_push_login` - `PushLoginChallenge` | realm + user | immutable bindings + browser verifier | one `consumed_at` | Rechecks registration, approval, expiry and browser binding atomically; one winner only. | file `qid-storage/src/file/push.rs:254`; sql `qid-storage/src/sql/push.rs:263` |
| `try_resend_push_login` - `PushLoginChallenge` | realm + user + purpose quota, current authenticator | exact expected challenge/nonce/browser bindings | fresh nonce verifier; append-only bounded send history | Locks quota then authenticator then challenge, preserving current attempts and original lifetime. Initial/resend admissions share one rolling quota; provider failure does not refund it. | file `qid-storage/src/file/push.rs`; sql `qid-storage/src/sql/push.rs` |
| `cleanup_expired_push_records` - expired issuance | global maintenance | ID + issuance + expiry + pending state/snapshot | removal only | At most 1000 rows per call; strictly retain the maximum quota window and all enrolled/revoked authenticators. | file `qid-storage/src/file/push.rs`; sql `qid-storage/src/sql/push.rs` |

Push issuance has no unrestricted creation entry point. Admission `issued_at` is
sampled from trusted server time **after** the storage
and owner/purpose admission locks are held. It is persisted separately from the
challenge lifecycle (`created_at`, `expires_at`), which must satisfy
`created_at <= issued_at < expires_at`. Creation supplied by the service/device
is never authority for quota accounting. Both `try_issue_*` methods and login resend
require a positive maximum and a window of 1..=86400 seconds, counting every
issuance in that owner/purpose window regardless of its subsequent lifecycle.
Cleanup accepts only 1..=1000 rows per call and retains registration issuance
and immutable login expiry at the exact 86400-second retention boundary. SQL expiry/state metadata is indexed, mirrors
JSON on every read and transition, and is cleared for enrolled/revoked
authenticators. Cleanup selects only expired eligible rows with a bounded LIMIT;
conditional deletes recheck pending state, expiry, issuance and the selected JSON
under the database row lock, so concurrent activation cannot delete an enrolled
registration. PostgreSQL cleanup also takes the same owner/purpose admission
lock before deletion, so it cannot remove quota history between admission-time
sampling and counting. SQLite selection/deletion remains under BEGIN IMMEDIATE.
File cleanup scans but selects only up to `limit` deterministic oldest candidates
with a bounded heap (O(N log limit) work, O(limit) selection memory). It retains
only removed records for rollback, at most 1000, never a full-store clone.
Serialization for durable file persistence still covers the full store.


## realm

Model type: the `realms` row (no model struct in `qid-core`). Owner: the
tenant (`tenant_id`); the table declares `UNIQUE(issuer)`
(`qid-storage/migrations/20250101000001_initial_schema.sql:6`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_realm` - `realms` row | tenant (`tenant_id`) | globally unique realm `id` and `issuer` | issuer, `display_name` | File: duplicate IDs in either realm map and duplicate issuers return `Conflict` before mutation; after the check it removes residual state and inserts the new binding under the same write lock (`qid-storage/src/file/realm.rs:20`, `qid-storage/src/file/realm.rs:28`, `qid-storage/src/file/realm.rs:30`, `qid-storage/src/file/realm.rs:33`, `qid-storage/src/file/realm.rs:36`). SQL: transactionally inserts with `ON CONFLICT DO NOTHING`; `ensure_upsert_applied` maps a duplicate ID or issuer to `Conflict` before cleanup, then the successful create removes residual state before commit (`qid-storage/src/sql/realm.rs:14`, `qid-storage/src/sql/realm.rs:15`, `qid-storage/src/sql/realm.rs:25`, `qid-storage/src/sql/realm.rs:28`). Both preserve the incumbent and do not clean on conflict. | file `qid-storage/src/file/realm.rs:20`, `qid-storage/src/file/realm.rs:30`, `qid-storage/src/file/realm.rs:33`; sql `qid-storage/src/sql/realm.rs:14`, `qid-storage/src/sql/realm.rs:25`, `qid-storage/src/sql/realm.rs:28`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:6` |
| `delete_realm` (delete) | expected tenant (`tenant_id`) | global realm `id` | none, removal of the realm and its live owned state | File: compares `realm_tenants[id]` to the expected tenant under the exclusive write lock before removing state; immediate persistence/rollback stays inside the critical section. SQL: tenant-qualified no-op `UPDATE` locks the parent in the deletion transaction before cleanup; zero matched rows return success without cleanup. After the guard, both remove owned live state and keep independent audit/retention/SIEM history. Unknown and foreign-tenant realms are identical no-ops, including orphaned data without a tenant-bound parent. | file `qid-storage/src/file/realm.rs:76`, `qid-storage/src/file/realm.rs:103`, `qid-storage/src/file/realm.rs:110`, `qid-storage/src/file/realm.rs:127`; sql `qid-storage/src/sql/realm.rs:58`, `qid-storage/src/sql/realm.rs:62`, `qid-storage/src/sql/realm.rs:68`, `qid-storage/src/sql/realm.rs:72`, `qid-storage/src/sql/realm.rs:85`, `qid-storage/src/sql/realm.rs:108` |

Successful creation also establishes a fresh ownership boundary for an absent
realm ID: legacy parent-only deletion may have left non-FK live records behind.
File checks ID/issuer conflicts, then reuses `Store::remove_realm` under its
exclusive store lock before inserting the new tenant/issuer
(`qid-storage/src/file/realm.rs:20`, `qid-storage/src/file/realm.rs:30`,
`qid-storage/src/file/realm.rs:127`). SQL first claims the ID with the insert,
then reuses deletion's static child cleanup in the same transaction before
commit; cleanup failure rolls back the insert and deletes
(`qid-storage/src/sql/realm.rs:14`, `qid-storage/src/sql/realm.rs:28`,
`qid-storage/src/sql/realm.rs:85`). Conflicting creation never cleans data.
This does not authorize deletion of unknown/foreign realms: their delete guard
remains a no-op. Creation cleanup preserves independent audit/retention/SIEM
history and tenant/global records, just as deletion does. No schema or migration
change is involved.

The admin handler passes the authenticated admin's tenant to storage while retaining
its existing no-content/audit path (`qid-admin/src/directory.rs:110`). The local
CLI snapshots the stored tenant and passes it to deletion rather than bypassing
the guard (`qidc/src/main.rs:597`). This binds deletion to the expected tenant,
not to a particular incarnation of a realm within that same tenant.

The shared SQL path uses static numbered parameters for the guard and every
cleanup statement. The no-op `UPDATE` obtains SQLite's write serialization and
a PostgreSQL row lock without requiring `FOR UPDATE` in SQLx Any. The lock is
held through child cleanup and parent deletion, so concurrent delete/recreate
cannot substitute a foreign-owned root under an authorized cleanup. At
PostgreSQL READ COMMITTED, a waiter rechecks a changed/deleted row before
matching; this is not a separate ownership pre-read.

Deterministic stale-owner regressions recreate the same ID for tenant B and
prove a later tenant A deletion preserves the replacement root, live inventory
and independent history (`qid-storage/src/file/realm_tests.rs:288`,
`qid-storage/src/sql/realm_tests.rs:235`). Parent-absent tests now explicitly
preserve unowned orphans rather than cleaning them through a request with no
provable tenant binding (`qid-storage/src/file/realm_tests.rs:231`,
`qid-storage/src/sql/realm_tests.rs:198`). Existing same-tenant deletion,
rollback, cancellation and persistence tests remain. The opt-in server test
also queues deletion behind a PostgreSQL parent-row lock, deletes/recreates the
root, verifies READ COMMITTED rechecking, and checks foreign-tenant preservation
of FK users and non-FK service-account data before successful B cleanup
(`qid-storage/tests/postgres_push.rs:499`). It runs in the configured PostgreSQL
test target and skips locally when `QID_TEST_POSTGRES_URL` is unset; SQLite
success alone is not PostgreSQL execution evidence.

## rebac

Model type: `RelationshipTuple`. The tuple has no realm or tenant column
(`qid-core/src/models/rebac.rs:10`); the scope is the `namespace`, so this is
an internal record that is not tenant-scoped. The identity is the six-part
tuple, which is the SQL primary key
(`qid-storage/migrations/20250622000005_relationship_tuples.sql:9`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_relationship_tuple` - `RelationshipTuple` | namespace only; not realm- or tenant-scoped (no owner column in the model) | `(namespace, object_id, relation, subject_namespace, subject_id, subject_relation)` | `created_at_epoch_seconds` | File: checks the six-field identity under the exclusive write lock and returns `Conflict` without changing the incumbent (`qid-storage/src/file/rebac.rs:18`). SQL: static `ON CONFLICT` on the same six columns with `DO NOTHING`; `ensure_upsert_applied` returns `Conflict` for a duplicate (`qid-storage/src/sql/rebac.rs:9`, `qid-storage/src/sql/rebac.rs:21`). `created_at_epoch_seconds` is not identity, so a duplicate with another timestamp leaves the original tuple unchanged. Both refuse. | file `qid-storage/src/file/rebac.rs:18`; sql `qid-storage/src/sql/rebac.rs:24`; schema `qid-storage/migrations/20250622000005_relationship_tuples.sql:9` |
| `delete_relationship_tuple` (delete) | namespace only; not realm- or tenant-scoped (no owner column in the model) | the six-part tuple | none, removal | File: every stored tuple that matches the six parts is dropped, and a tuple that is not stored is a silent no-op (`qid-storage/src/file/rebac.rs:36`). SQL: `DELETE ... WHERE` the six parts match, and a tuple that is not stored is a silent no-op (`qid-storage/src/sql/rebac.rs:28`). Both remove by the whole identity. | file `qid-storage/src/file/rebac.rs:36`; sql `qid-storage/src/sql/rebac.rs:28` |

## saas

Model types: `CustomDomain`, `CiamBrand`, `AppCatalogEntry`,
`MarketplaceConnector`, `UsageBillingEvent`, `ComplianceEvidencePack`,
`DelegatedTenantAdmin`. The owner is the tenant (`tenant_id`); several writes
also require the referenced realm to belong to that tenant.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_custom_domain` - `CustomDomain` | tenant (`tenant_id`); the realm must belong to it | record `id`; the incumbent `realm_id` is retained on same-tenant updates; the shared migration enforces ASCII-case-insensitive hostname uniqueness for supported canonical hostnames (PostgreSQL applies C collation in its adapter) | hostname, certificate ref, verification fields, dates | File: another domain with the same hostname (case-insensitive) is refused with `Storage` (`qid-storage/src/file/saas.rs:68`, `qid-storage/src/file/saas.rs:71`); an ID already held by another tenant is refused with `Conflict` (`qid-storage/src/file/saas.rs:75`); a realm of another tenant is `Storage` (`qid-storage/src/file/saas.rs:63`). SQL: `ON CONFLICT(id) DO UPDATE ... WHERE` the tenant matches, so a foreign tenant updates no row and `ensure_upsert_applied` returns `Conflict` (`qid-storage/src/sql/saas.rs:50`, `qid-storage/src/sql/saas.rs:51`, `qid-storage/src/sql/saas.rs:68`); a case-insensitive duplicate hostname is a unique violation surfaced as `Storage` (`qid-storage/src/sql/row.rs:10`); a realm of another tenant is `Storage` (`qid-storage/src/sql/saas.rs:44`). Both refuse a foreign tenant with `Conflict`. | file `qid-storage/src/file/saas.rs:75`; sql `qid-storage/src/sql/saas.rs:51`, `qid-storage/src/sql/saas.rs:68` |
| `store_ciam_brand` - `CiamBrand` | tenant (`tenant_id`); the realm must belong to it | record `id`; the initial `realm_id` is retained on same-owner updates | display name, colours, logo and policy URIs, terms version, `active` | File: an ID already held by another tenant is refused with `Conflict` (`qid-storage/src/file/saas.rs:128`); a realm of another tenant is `Storage` (`qid-storage/src/file/saas.rs:124`). SQL: `ON CONFLICT(id) DO UPDATE ... WHERE` the tenant matches, so a foreign tenant updates no row and `ensure_upsert_applied` returns `Conflict` (`qid-storage/src/sql/saas.rs:113`, `qid-storage/src/sql/saas.rs:114`, `qid-storage/src/sql/saas.rs:129`); a realm of another tenant is `Storage` (`qid-storage/src/sql/saas.rs:107`). Both refuse a foreign tenant with `Conflict`. | file `qid-storage/src/file/saas.rs:128`; sql `qid-storage/src/sql/saas.rs:114`, `qid-storage/src/sql/saas.rs:129` |
| `delete_ciam_brand` (delete) | tenant (`tenant_id`) | record `id` | none, removal | File: the brand is removed only when its tenant matches, and a missing brand or a brand of another tenant is a silent no-op (`qid-storage/src/file/saas.rs:158`, `qid-storage/src/file/saas.rs:160`). SQL: `DELETE FROM ciam_brands WHERE id = ? AND tenant_id = ?` and a missing brand is a silent no-op (`qid-storage/src/sql/saas.rs:145`). Both are tenant-scoped. | file `qid-storage/src/file/saas.rs:160`; sql `qid-storage/src/sql/saas.rs:145` |
| `store_app_catalog_entry` - `AppCatalogEntry` | tenant (`tenant_id`); the realm must belong to it, and the referenced client and connector must exist | record `id`; the connector is tenant-bound by FK `(tenant_id, marketplace_connector_id)` to `(tenant_id, id)` (`qid-storage/migrations/20261101000003_app_catalog_connector_tenant_fk.sql`) | display name, category, OIDC client ID, SAML entity ID, SCIM flag, connector ID | File: an existing record ID is refused with `Conflict` (`qid-storage/src/file/saas.rs:216`, `qid-storage/src/file/saas.rs:217`); a foreign realm, a missing client or a connector of another tenant are `Storage` (`qid-storage/src/file/saas.rs:174`, `qid-storage/src/file/saas.rs:184`, `qid-storage/src/file/saas.rs:196`). SQL: plain `INSERT` maps duplicate IDs to `Conflict` (`qid-storage/src/sql/saas.rs:229`, `qid-storage/src/sql/saas.rs:243`); existing reference checks return `Storage` (`qid-storage/src/sql/saas.rs:168`, `qid-storage/src/sql/saas.rs:181`, `qid-storage/src/sql/saas.rs:195`), while the composite FK atomically rejects a stale cross-tenant connector reference. Both refuse a duplicate ID with `Conflict`. | file `qid-storage/src/file/saas.rs:216`; sql `qid-storage/src/sql/saas.rs:243`; schema `qid-storage/migrations/20261101000003_app_catalog_connector_tenant_fk.sql` |
| `delete_app_catalog_entry` (delete) | tenant (`tenant_id`) | record `id` | none, removal | File: the entry is removed only when its tenant matches, and a missing entry or an entry of another tenant is a silent no-op (`qid-storage/src/file/saas.rs:245`, `qid-storage/src/file/saas.rs:247`). SQL: `DELETE FROM app_catalog_entries WHERE id = ? AND tenant_id = ?` and a missing entry is a silent no-op (`qid-storage/src/sql/saas.rs:264`). Both are tenant-scoped. | file `qid-storage/src/file/saas.rs:247`; sql `qid-storage/src/sql/saas.rs:264` |
| `store_marketplace_connector` - `MarketplaceConnector` | tenant (`tenant_id`) | record `id`; `(tenant_id, id)` is the referenced unique key for catalog entries | provider, connector type, config, `enabled` | File: an existing record ID is refused with `Conflict` (`qid-storage/src/file/saas.rs:256`, `qid-storage/src/file/saas.rs:257`). SQL: `ON CONFLICT(id) DO NOTHING` and `rows_affected() == 0` is turned into `Conflict` (`qid-storage/src/sql/saas.rs:276`, `qid-storage/src/sql/saas.rs:287`). After deletion, an ID can be reused only if no catalog entry still references it; the composite FK prevents cross-tenant rebinding. | file `qid-storage/src/file/saas.rs:256`; sql `qid-storage/src/sql/saas.rs:276`, `qid-storage/src/sql/saas.rs:287`; schema `qid-storage/migrations/20261101000003_app_catalog_connector_tenant_fk.sql` |
| `store_usage_billing_event` - `UsageBillingEvent` | tenant (`tenant_id`) | record `id`; the schema also makes `(tenant_id, idempotency_key)` unique (`qid-storage/migrations/20250618000016_saas_models.sql:47`) | meter, quantity, `occurred_at`, dimensions | File: an existing record ID is refused with `Conflict` (`qid-storage/src/file/saas.rs:306`, `qid-storage/src/file/saas.rs:307`); a repeated idempotency key in the tenant is `Storage` (`qid-storage/src/file/saas.rs:311`, `qid-storage/src/file/saas.rs:314`). SQL: `ON CONFLICT(id) DO NOTHING` and `rows_affected() == 0` is turned into `Conflict` (`qid-storage/src/sql/saas.rs:333`, `qid-storage/src/sql/saas.rs:347`); a repeated idempotency key is a unique violation surfaced as `Storage` (`qid-storage/src/sql/row.rs:10`). Both refuse a duplicate ID with `Conflict` and a repeated key with `Storage`. | file `qid-storage/src/file/saas.rs:306`; sql `qid-storage/src/sql/saas.rs:333`, `qid-storage/src/sql/saas.rs:347` |
| `store_compliance_evidence_pack` - `ComplianceEvidencePack` | tenant (`tenant_id`) | record `id` | period, controls, object URI, sha256 | File: an existing record ID is refused with `Conflict` (`qid-storage/src/file/saas.rs:349`, `qid-storage/src/file/saas.rs:350`). SQL: `ON CONFLICT(id) DO NOTHING` and `rows_affected() == 0` is turned into `Conflict` (`qid-storage/src/sql/saas.rs:370`, `qid-storage/src/sql/saas.rs:387`). Both refuse with `Conflict`. | file `qid-storage/src/file/saas.rs:349`; sql `qid-storage/src/sql/saas.rs:370`, `qid-storage/src/sql/saas.rs:387` |
| `store_delegated_tenant_admin` - `DelegatedTenantAdmin` | tenant (`tenant_id`); every allowed realm must belong to it | record `id`; revocation is terminal for this ID | subject, roles, allowed realm IDs, granted by and `expires_at` while active; `revoked` transitions only from `false` to `true` | File: active same-tenant updates remain allowed; the write-lock check binds both tenant and active state, so a foreign or revoked ID returns `Conflict` without mutation (`qid-storage/src/file/saas.rs:399`, `qid-storage/src/file/saas.rs:404`); a realm of another tenant or a missing realm is `BadRequest` (`qid-storage/src/file/saas.rs:387`, `qid-storage/src/file/saas.rs:392`). SQL: `ON CONFLICT(id) DO UPDATE` requires matching tenant and `revoked = 0`, so foreign or revoked IDs update no row and return `Conflict` (`qid-storage/src/sql/saas.rs:427`, `qid-storage/src/sql/saas.rs:441`); a realm of another tenant or a missing realm is `BadRequest` (`qid-storage/src/sql/saas.rs:415`, `qid-storage/src/sql/saas.rs:419`). Both require a fresh ID to regrant after revocation. | file `qid-storage/src/file/saas.rs:399`; sql `qid-storage/src/sql/saas.rs:427`, `qid-storage/src/sql/saas.rs:441` |
| `revoke_delegated_tenant_admin` - `DelegatedTenantAdmin` | tenant (`tenant_id`) | record `id` | `revoked` transitions only from `false` to `true` and is terminal; repeated revoke preserves the same state | File: an unknown ID or an ID of another tenant is `NotFound` (`qid-storage/src/file/saas.rs:422`). SQL: `UPDATE delegated_tenant_admins SET revoked = 1 WHERE tenant_id = ? AND id = ?` and no affected row is `NotFound` (`qid-storage/src/sql/saas.rs:461`, `qid-storage/src/sql/saas.rs:469`). Both preserve the revoked state; regrant requires a new ID. | file `qid-storage/src/file/saas.rs:422`; sql `qid-storage/src/sql/saas.rs:461`, `qid-storage/src/sql/saas.rs:469` |
| `delete_custom_domain` (delete) | tenant (`tenant_id`) | record `id` | none, removal | File: the record is removed when its tenant matches (`qid-storage/src/file/saas.rs:109`). SQL: `DELETE ... WHERE id = ? AND tenant_id = ?` (`qid-storage/src/sql/saas.rs:84`). Both refuse to delete another tenant's record. | file `qid-storage/src/file/saas.rs:109`; sql `qid-storage/src/sql/saas.rs:84` |
| `delete_marketplace_connector` (delete) | tenant (`tenant_id`) | record `id` | none, removal | File: a connector still referenced by a catalog entry of the tenant is `Storage`; otherwise the record is removed when its tenant matches (`qid-storage/src/file/saas.rs:285`, `qid-storage/src/file/saas.rs:288`, `qid-storage/src/file/saas.rs:295`). SQL: the reference precheck is `Storage` (`qid-storage/src/sql/saas.rs:319`); the tenant-scoped delete (`qid-storage/src/sql/saas.rs:321`) is additionally protected by the composite FK's `ON DELETE RESTRICT`, so a concurrent reference cannot be orphaned. Both preserve referenced connectors. | file `qid-storage/src/file/saas.rs:288`; sql `qid-storage/src/sql/saas.rs:319`, `qid-storage/src/sql/saas.rs:321`; schema `qid-storage/migrations/20261101000003_app_catalog_connector_tenant_fk.sql` |

Custom-domain hostnames use ASCII-case-insensitive uniqueness in File and SQL for
supported inputs: validation requires the URL parser's canonical ASCII hostname.
Same-ID, same-tenant updates remain supported; a hostname cannot move to a second
ID or tenant. The shared SQL migration preflights collisions transactionally and
fails without selecting, rewriting or deleting legacy rows, or advancing the
migration ledger. Its canonical bytes and checksum remain unchanged: SQLite uses
`LOWER(hostname)`, while the PostgreSQL adapter applies `COLLATE "C"` to the
hostname in both the guard and unique index. If migration fails, inspect ambiguous
hostnames with the query for that database:

SQLite:

```sql
SELECT LOWER(hostname), COUNT(*) FROM custom_domains
GROUP BY LOWER(hostname) HAVING COUNT(*) > 1;
```

PostgreSQL:

```sql
SELECT LOWER(hostname COLLATE "C"), COUNT(*) FROM custom_domains
GROUP BY LOWER(hostname COLLATE "C") HAVING COUNT(*) > 1;
```

Inspect each group's rows (including IDs, tenants and realms), explicitly repair
the hostname bindings externally, then retry migration. The product does not
choose which legacy domain or tenant should retain a hostname.

AppCatalog connector references now have a composite tenant/ID foreign key,
which also prevents a connector delete/recreate race from rebinding an entry to
another tenant. Migration `20261101000003_app_catalog_connector_tenant_fk`
fails with the named `app_catalog_connector_tenant_preflight` check if existing
entries point to missing or foreign-tenant connectors; it rolls back the table
rebuild and preserves all rows. Inspect those references with:

```sql
SELECT e.id, e.tenant_id, e.marketplace_connector_id, c.tenant_id AS connector_tenant_id
FROM app_catalog_entries AS e
LEFT JOIN marketplace_connectors AS c ON c.id = e.marketplace_connector_id
WHERE e.marketplace_connector_id IS NOT NULL
  AND (c.id IS NULL OR c.tenant_id <> e.tenant_id);
```

Resolve each row's intended connector externally; update the reference only
after confirming the correct tenant binding, then retry migration. The migration
never chooses a connector, changes a reference, or deletes a row.

## saml

`SamlPersistentNameIdBinding` is the one-way reverse index for a persistent
NameID issued at SAML SSO. Its identity key is a SHA-256 digest of
`(realm, SP entity ID, issued value)`; the immutable owner fields are that
realm, SP, bound user and a fingerprint of the pairwise secret that issued the
value. The bound `session_id` and `expires_at` are mutable: a later live session
of the same user and SP refreshes both. SSO is the only writer; `created_at`
must equal the trusted now, and a different value in any immutable owner field
on the same key is `Conflict` without replacing the incumbent. Reads require
an exact key, realm and SP and a currently valid time window; the caller still
compares the value and secret fingerprint in constant time and checks the
bound session's state. Rows end with that session's absolute expiry and are
removed by the writer's bounded cleanup (at most 1000 per call).

| Method - record type | Owner key | Identity key | Mutable fields | Transition rule | Sources |
| --- | --- | --- | --- | --- | --- |
| `store_saml_persistent_name_id` - `SamlPersistentNameIdBinding` | realm + SP + user + secret fingerprint | digest of realm + SP + issued value | session ID, expiry, timestamps | Requires `created_at == now`; a different session of the same owner refreshes the binding, any other immutable owner field is `Conflict`. | file `qid-storage/src/file/saml.rs:8`; sql `qid-storage/src/sql/saml.rs:37`; schema `qid-storage/migrations/20261116000001_saml_persistent_name_ids.sql:4` |
| `get_saml_persistent_name_id` - issued binding | realm + SP | exact digest key | none | Missing, foreign, malformed, not-yet-valid or expired rows return none. | file `qid-storage/src/file/saml.rs:39`; sql `qid-storage/src/sql/saml.rs:65` |
| `cleanup_expired_saml_persistent_name_ids` - expired binding | global maintenance | digest key + expiry | removal | Removes only expired rows, at most 1000 per call; the caller supplies the trusted time and bound. | file `qid-storage/src/file/saml.rs:63`; sql `qid-storage/src/sql/saml.rs:86` |

## scim

Inbound user/group PUT and PATCH, and user soft-delete, carry the realm from the
initial visibility check into `mutate_scim_user` / `mutate_scim_group`, including
requests without `If-Match`. The callback checks that realm under File's exclusive
lock or SQL's row transaction before transforming the current row. A missing or
cross-realm replacement returns 404 for unconditional writes; conditional writes
retain their ETag/realm checks and 412 result. Bulk writes with a realm context
carry that validated context realm into the same callback. Hard deletes retain
the existing realm-bound atomic deletion and idempotent no-op semantics.
Both mutation methods return the resource and a `changed` flag for accepted
outcomes. `Unchanged` returns the locked row with `changed: false`, skipping
File persistence and SQL `UPDATE`. `Replace` and `Delete` return the new or
removed row with `changed: true`. PATCH selects `Unchanged` only after all
operations and final validation leave the stored resource unchanged.

Model types: `ScimUser`, `ScimGroup`, `ScimDeviceRecord`,
`ScimEventSubscriptionRecord`. Owner: realm (`realm_id`). The tables also
declare `UNIQUE(realm_id, user_name)` and `UNIQUE(realm_id, display_name)`
(`qid-storage/migrations/20250101000001_initial_schema.sql:217`,
`qid-storage/migrations/20250101000001_initial_schema.sql:227`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `apply_hr_batch` - `HrBatch` / `HrReceipt` | realm + provider (`realm_id`, `provider_id`) ordering domain; users remain realm-scoped | receipt pair; positive contiguous sequence; expected user identities are immutable | next sequence, request digest, non-PII counters, and full planned HR user replacements | Both: same latest sequence/digest replays without user/receipt writes; different/gap/stale sequence conflicts. Revalidate expected targets, ambiguity and names under backend serialization; all changes and receipt advance commit together or none do. File persists a candidate before publishing, even in interval mode; SQL uses one transaction with writer serialization and a guarded receipt update. Uncertain persistence/commit errors require identical retry, not a rollback claim. | `qid-storage/src/hr.rs:79`; file `qid-storage/src/file/hr.rs:35`; SQL `qid-storage/src/sql/hr.rs:41`, `qid-storage/src/sql/hr.rs:84` |
| `create_scim_user` - `ScimUser` | realm (`realm_id`) | record `id`; the schema also names a user by `(realm_id, user_name)` | external ID, user name, name, emails, enterprise fields, provider, `active`, `deprovisioned_at` | File: `create_scim_user` calls typed `insert_new`; under the exclusive lock, it checks global record ID and `(realm, user_name)` before insertion or save, returning `Conflict` for either (`qid-storage/src/file/scim.rs:19-21`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:36-45`). SQL performs a static `INSERT` without pre-read; a unique-constraint violation becomes `Conflict`, while other storage errors are preserved (`qid-storage/src/sql/scim.rs:79-110`, `qid-storage/src/sql/row.rs:22-30`). The File and SQLite contract tests exercise duplicate IDs and realm/user-name collisions, incumbent preservation, and same-name allowance across realms (`qid-storage/tests/scim_cas.rs:469-544`, `qid-storage/tests/scim_cas.rs:546-569`). The inbound SCIM user-creation path validates, builds the server-owned record, and calls the repository create method (`qid-scim/src/inbound/users.rs:133-173`). Both backends agree; the same user name in another realm succeeds. | file `qid-storage/src/file/scim.rs:19-21`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:36-45`; sql `qid-storage/src/sql/scim.rs:79-110`, `qid-storage/src/sql/row.rs:22-30`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:207-218`; tests `qid-storage/tests/scim_cas.rs:469-569`; caller `qid-scim/src/inbound/users.rs:133-173` |
| `update_scim_user` - `ScimUser` | realm (`realm_id`) | record `id`; `(realm_id, user_name)` | all other replacement fields | Both delegate to `mutate_scim_user`: replace only an existing row under the File write lock or SQL row transaction; changing ID/realm is `BadRequest`, and an absent ID is a successful no-op. Reusing another row’s `user_name` in the same realm fails as `Storage` and leaves both rows unchanged. File checks its typed identity projection under the lock; SQL’s `UNIQUE(realm_id, user_name)` rejects inside the update transaction. | file `qid-storage/src/file/scim.rs`; sql `qid-storage/src/sql/scim.rs` |
| `mutate_scim_user` - `ScimUser` | realm (`realm_id`) in the record; write is not realm-filtered | record `id`; `(realm_id, user_name)` | callback replacement fields | File: under the write lock, an unknown ID or rejected mutation returns `Ok(None)`; changing ID or realm returns `BadRequest`; a same-realm `user_name` collision returns `Storage` before replacement. SQL: the row transaction has the same missing/rejected/identity results; a duplicate `user_name` fails the unique constraint as `Storage` and leaves the incumbent unchanged. | file `qid-storage/src/file/scim.rs`; sql `qid-storage/src/sql/scim.rs` |
| `delete_scim_user` (delete) | optional expected realm (`realm_id`) | record `id` | none, removal | Both delegate to the atomic mutation: a supplied realm must match the incumbent, otherwise no row is removed. No realm permits unrestricted deletion. Missing and mismatched rows return `None`; a successful deletion returns the removed row. File checks under its exclusive lock; SQL checks under its row transaction. | file `qid-storage/src/file/scim.rs`; sql `qid-storage/src/sql/scim.rs` |
| `create_scim_group` - `ScimGroup` | realm (`realm_id`) | record `id`; the schema also names a group by `(realm_id, display_name)` | display name, members | File: `create_scim_group` calls typed `insert_new`; under the exclusive lock, it checks global record ID and `(realm, display_name)` before insertion or save, returning `Conflict` for either and preserving the incumbent (`qid-storage/src/file/scim.rs:75-77`, `qid-storage/src/file/insert.rs:72-97`, `qid-storage/src/file/insert.rs:47-56`). SQL performs a static `INSERT` without pre-read; a unique-constraint violation becomes `Conflict`, while other storage errors are preserved (`qid-storage/src/sql/scim.rs:202-225`, `qid-storage/src/sql/row.rs:22-30`). The shared File/SQLite contract checks duplicate IDs, same-realm display-name collisions, incumbent preservation, cross-realm ID collision, and same-name allowance across realms (`qid-storage/tests/scim_cas.rs:580-680`; `file_scim_create_group_conflict`, `sqlite_scim_create_group_conflict`). The inbound `create_group_record` validates and creates the server-owned record; both the Groups POST route and Bulk creation call it (`qid-scim/src/inbound/groups.rs:78-101`, `qid-scim/src/inbound/bulk.rs:225-230`; API flows `qid-scim/tests/scim_users/discovery.rs:53`, `qid-scim/tests/scim_users/user.rs:5`). Both backends agree; the same display name in another realm succeeds. | file `qid-storage/src/file/scim.rs:75-77`, `qid-storage/src/file/insert.rs:47-56,72-97`; sql `qid-storage/src/sql/scim.rs:202-225`, `qid-storage/src/sql/row.rs:22-30`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:220-228`; tests `qid-storage/tests/scim_cas.rs:580-680`, `qid-scim/tests/scim_users/discovery.rs:53`, `qid-scim/tests/scim_users/user.rs:5`; callers `qid-scim/src/inbound/groups.rs:78-101`, `qid-scim/src/inbound/bulk.rs:225-230` |
| `update_scim_group` - `ScimGroup` | realm (`realm_id`) | record `id`; `(realm_id, display_name)` | display name and members JSON | Both repository methods delegate to `mutate_scim_group`: only an existing group is replaced; the method returns `Ok(())` for a missing ID and rejects changing ID or realm as `BadRequest`. Reusing another row’s `display_name` in the same realm fails as `Storage` without changing either row. File checks the typed `(realm_id, display_name)` identity under its write lock; SQL attempts the update in a row transaction against `UNIQUE(realm_id, display_name)`. The shared File/SQLite contract covers replacement, identity rejection, missing-row no-op, collision preservation and compare-and-mutate races. Directory group sync calls `update_scim_group`; SCIM HTTP PUT/PATCH and Bulk updates call `mutate_scim_group` through `write_group` instead. | file `qid-storage/src/file/scim.rs:113-129,236-274`, `qid-storage/src/file/insert.rs:47-55`; sql `qid-storage/src/sql/scim.rs:269-313`, `qid-storage/src/sql/row.rs:10-14`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:220-228`; tests `qid-storage/tests/scim_cas.rs:224-363,366-388`, `qid-scim/tests/scim_users/discovery.rs:53`, `qid-scim/tests/scim_users/query.rs:4`, `qid-scim/tests/scim_users/patch.rs:4`, `qid-directory/src/tests.rs:573-672`; callers `qid-directory/src/lib.rs:112`, `qid-scim/src/inbound/groups.rs:123-175,178-223,312-336`, `qid-scim/src/inbound/bulk.rs:225-274` |
| `mutate_scim_group` - `ScimGroup` | realm (`realm_id`) in the record; mutation itself is not realm-filtered | record `id`; `(realm_id, display_name)` | callback-selected replacement fields or deletion | File: under the exclusive write lock, an unknown ID or `Reject` returns `Ok(None)`; replacement cannot change ID/realm (`BadRequest`), and a same-realm `display_name` collision returns `Storage` before replacement. SQL: the row transaction has the same missing/rejected/identity results; the schema rejects a duplicate `display_name`, mapped to `Storage`, and the shared contract confirms both rows remain unchanged. The trait default `delete_scim_group` uses this callback: a supplied realm mismatch rejects, while absent realm permits deletion. SCIM PUT/PATCH and conditional DELETE call `mutate_scim_group`; unconditioned DELETE delegates through the trait default, and Bulk reuses these helpers. | file `qid-storage/src/file/scim.rs:122-129,236-274`, `qid-storage/src/file/insert.rs:47-55`; sql `qid-storage/src/sql/scim.rs:278-313`, `qid-storage/src/sql/row.rs:10-14`; trait `qid-storage/src/traits.rs:474-496`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:220-228`; tests `qid-storage/tests/scim_cas.rs:224-363,366-388`, `qid-scim/tests/scim_users/discovery.rs:53`, `qid-scim/tests/scim_users/query.rs:4`, `qid-scim/tests/scim_users/patch.rs:4`; callers `qid-scim/src/inbound/groups.rs:123-175,178-223,285-335`, `qid-scim/src/inbound/bulk.rs:225-274,292-306` |
| `delete_scim_group` (delete) | optional expected realm (`realm_id`) | record `id` | none, removal | The trait default delegates to `mutate_scim_group`: missing IDs and supplied-realm mismatches return `None` without deletion; absent realm permits ID-only deletion, and success returns the removed group. File routes the callback to `mutate_resource`, which handles missing/Reject/Delete under the exclusive store lock and saves applied deletion. SQL locks the row in a transaction, deletes and commits before returning it. Unconditional SCIM DELETE passes the resource realm through the default; conditional DELETE uses `mutate_scim_group` with an ETag callback. Bulk DELETE reuses `delete_group_record`. | trait `qid-storage/src/traits.rs:474-490`; file `qid-storage/src/file/scim.rs:122-129,234-274`; sql `qid-storage/src/sql/scim.rs:278-313,436-474`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:220-228`; tests `qid-storage/tests/scim_cas.rs:224-268,365-388`, `qid-scim/tests/scim_users/discovery.rs:53`, `qid-scim/tests/scim_users/user.rs:5`; callers `qid-scim/src/inbound/groups.rs:260-310`, `qid-scim/src/inbound/bulk.rs:292-306` |
| `create_scim_device`, `create_scim_event_subscription` | realm (`realm_id`) | record `id` | none on collision | Both return `Conflict` for an existing ID in any realm without modifying it. File checks and inserts under the write lock; SQL uses `INSERT ... ON CONFLICT(id) DO NOTHING` and treats zero inserted rows as a conflict. These methods back the auxiliary SCIM POSTs. | file `qid-storage/src/file/scim.rs`; SQL `qid-storage/src/sql/scim.rs`; tests `qid-storage/tests/scim_cas.rs` |
| `upsert_scim_device` - `ScimDeviceRecord` | realm (`realm_id`) | record `id` | display name, manufacturer, model, OS, OS version, `last_seen` | File checks the incumbent realm under the exclusive write lock; a foreign realm returns `Conflict`, while the same realm replaces the record. SQL uses `ON CONFLICT(id) DO UPDATE ... WHERE scim_devices.realm_id = excluded.realm_id`; a foreign realm updates no row and `ensure_upsert_applied` returns the same `Conflict`. Both preserve the incumbent on cross-realm attempts. | file `qid-storage/src/file/scim.rs::upsert_scim_device`; sql `qid-storage/src/sql/scim.rs::upsert_scim_device` |
| `upsert_scim_event_subscription` - `ScimEventSubscriptionRecord` | realm (`realm_id`) | record `id` | callback URL, event types, `enabled` (`created_at` preserved) | File checks the incumbent realm under the exclusive write lock; a foreign realm returns `Conflict`, while a same-realm update replaces mutable fields and retains the incumbent `created_at`. SQL conditionally updates only callback URL, event types, and `enabled` when the realm matches; it also retains `created_at` and returns the same `Conflict` for a foreign realm. The shared owner-contract helper exercises both backends. | file `qid-storage/src/file/scim.rs::upsert_scim_event_subscription`; sql `qid-storage/src/sql/scim.rs::upsert_scim_event_subscription` |
| `delete_scim_device` (delete) | optional expected realm (`realm_id`) | record `id` | none, removal | File: under the exclusive write lock a supplied realm must match the incumbent or no row is removed; `None` removes any realm and a missing or mismatched row reports `false` (`qid-storage/src/file/scim.rs:178`, `qid-storage/src/file/scim.rs:180`). SQL: `DELETE ... WHERE id = ? AND realm_id = COALESCE(?, realm_id)` reports `false` for a missing or mismatched row (`qid-storage/src/sql/scim.rs:361`, `qid-storage/src/sql/scim.rs:363`). The route passes `ScimRequestContext` realm with no pre-read and maps `false` to 404 (`qid-scim/src/lib.rs:139`, `qid-scim/src/inbound/auxiliary.rs:464`). | file `qid-storage/src/file/scim.rs:178`; sql `qid-storage/src/sql/scim.rs:361`; route `qid-scim/src/lib.rs:139`; handler `qid-scim/src/inbound/auxiliary.rs:464` |
| `delete_scim_event_subscription` (delete) | optional expected realm (`realm_id`) | record `id` | none, removal | File: under the exclusive write lock a supplied realm must match the incumbent or no row is removed; `None` removes any realm and a missing or mismatched row reports `false` (`qid-storage/src/file/scim.rs:233`, `qid-storage/src/file/scim.rs:239`). SQL: `DELETE ... WHERE id = ? AND realm_id = COALESCE(?, realm_id)` reports `false` for a missing or mismatched row (`qid-storage/src/sql/scim.rs:422`, `qid-storage/src/sql/scim.rs:428`). The route passes `ScimRequestContext` realm with no pre-read and maps `false` to 404 (`qid-scim/src/lib.rs:156`, `qid-scim/src/inbound/auxiliary.rs:464`). | file `qid-storage/src/file/scim.rs:233`; sql `qid-storage/src/sql/scim.rs:422`; route `qid-scim/src/lib.rs:156`; handler `qid-scim/src/inbound/auxiliary.rs:464` |

## service_account

Model type: `ServiceAccount`. Owner: realm (`realm_id`); the record references
a `client_id`.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_service_account` - `ServiceAccount` | realm (`realm_id`) | record `id`; identity pair (`realm_id`, `client_id`) | description | File: a duplicate record ID or realm/client pair is refused with `Conflict` under the exclusive write lock. SQL: `ON CONFLICT DO NOTHING` and `ensure_upsert_applied` turn either primary-key or unique-pair conflict into `Conflict`; the pair has a unique index. Both preserve the incumbent, and the same client ID in different realms remains allowed. File lookup of a legacy ambiguous pair returns `Conflict`, never an arbitrary principal. | file `qid-storage/src/file/service_account.rs:10`, `qid-storage/src/file/service_account.rs:17`; sql `qid-storage/src/sql/service_account.rs:9`, `qid-storage/src/sql/service_account.rs:19`; migration `qid-storage/migrations/20261101000001_service_account_identity_unique.sql` |
| `delete_service_account` (delete) | optional expected realm, matched to the record's `realm_id` when supplied | record `id` | none, removal | File: `Some(realm)` compares the owner and removes under the exclusive write lock; missing or foreign rows return `NotFound` unchanged. `None` deletes by ID without an owner check; an existing row is removed, while a missing ID succeeds as a no-op and still saves the store (`qid-storage/src/file/service_account.rs:51`). SQL: one static `DELETE` includes the optional realm predicate; a scoped zero-row result is `NotFound`, while `None` deletes by ID and succeeds regardless of the affected-row count (`qid-storage/src/sql/service_account.rs:49`). | file `qid-storage/src/file/service_account.rs:51`; sql `qid-storage/src/sql/service_account.rs:49` |

The SQLite migration `20261101000001_service_account_identity_unique` checks for duplicate pairs before adding the unique index. If legacy duplicates exist, the migration transaction fails and preserves every row; an operator must inspect `SELECT realm_id, client_id, COUNT(*) FROM service_accounts GROUP BY realm_id, client_id HAVING COUNT(*) > 1`, repair the identity bindings externally, then retry. The application never selects, merges, or deletes an ambiguous principal.

For first-use `client_credentials`, the endpoint preserves the legacy global
`service:{client_id}` ID when creation succeeds. If that ID conflicts and no
account exists for the requested `(realm_id, client_id)`, it tries
`service2:{UTF-8 byte length}:{realm_id}:{client_id}`. A conflict on this
fallback triggers a re-read of the exact pair; only a matching incumbent is
reused, and an unrelated ID collision remains `Conflict`. This retry does not
weaken the storage-level global ID uniqueness above (`qid-oauth/src/endpoints/token_grant.rs`).

The admin handler authorizes for the path realm and retains its realm-list pre-read for the established 404 response, then passes `Some(realm)` to the atomic storage delete (`qid-admin/src/identity.rs:325-343`). If the row is replaced between the pre-read and delete, File/SQL refuse a different realm and the handler returns before emitting a success audit. The create handler uses `Ulid::new()` rather than accepting an account ID (`qid-admin/src/identity.rs:288-296`); stale-ID reuse is conditional and is not claimed as a production exploit.

The `client_credentials` first-use path preserves the established `service:{client_id}` ID when available. If that global ID conflicts but no service account for this realm/client exists, it retries with a deterministic ID derived injectively from both values (`service2:{realm byte length}:{realm_id}:{client_id}`), distinct from legacy IDs and ULID-created admin accounts. This handles a stale account left after its client was removed and the client ID later reused in another realm, without changing ordinary token subjects. Existing persisted accounts are selected by `(realm_id, client_id)` and retain their stored IDs (`qid-oauth/src/endpoints/token_grant.rs:198-217`).

## session

Model type: `Session`. Owner: realm and user (`realm_id`, `user_id`); the
session ID is the primary key (`qid-storage/migrations/20250101000001_initial_schema.sql:56`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_session` - `Session` | realm + user (`realm_id`, `user_id`) | record `id` | `idle_expires_at`, `revoked`, `cnf` | An existing ID is refused with `BadRequest`, including concurrent creates, without replacing the incumbent. File validates under the write lock; SQL uses `ON CONFLICT(id) DO NOTHING` and maps zero inserted rows to `BadRequest`, preserving other database errors. The shared `concurrent_session_creation_holds_in_both_backends` contract checks one winner, duplicate error classes and incumbent payload preservation. | file `qid-storage/src/file/session.rs:9`, `qid-storage/src/domain/mod.rs:19`; sql `qid-storage/src/sql/session.rs:7` |
| `update_session_idle_expiry` - `Session` | realm + user | record `id` | `idle_expires_at` | File: the optional realm predicate is checked under the exclusive write lock; an unknown or foreign-realm ID returns `false` without mutation (`qid-storage/src/file/session.rs:21-34`). SQL: one `UPDATE` includes `(? IS NULL OR realm_id = ?)` with no pre-read; an unknown or foreign-realm ID affects no rows (`qid-storage/src/sql/session.rs:47-62`). `None` retains the context-free ID-only operation. | file `qid-storage/src/file/session.rs:21-34`; sql `qid-storage/src/sql/session.rs:47-62` |
| `revoke_session` - `Session` | realm + user | record `id` | `revoked` | File: under the exclusive write lock, only a matching live session changes to revoked and returns `true`; missing, wrong-realm (when scoped), or already-revoked sessions return `false` unchanged (`qid-storage/src/file/session.rs:37-50`). SQL: one atomic `UPDATE` predicates on ID, `revoked = 0`, and the optional realm; it returns `true` only when a live row changes (`qid-storage/src/sql/session.rs:65-75`). `None` omits only the realm predicate, so missing or already-revoked sessions still return `false`. | file `qid-storage/src/file/session.rs:37-50`; sql `qid-storage/src/sql/session.rs:65-75` |

Call-site review:

- Browser refresh and revoke retain `load_browser_session` realm checks for their existing response behavior, and now also pass `Some(realm)` to the atomic storage update/revoke (`qid-session/src/api/session.rs:14-61`). `SessionManager::create_with_regeneration` passes the selected realm when revoking an old cookie ID, so a foreign-realm row is not revoked (`qid-session/src/browser.rs:71-82`). The password, TOTP, WebAuthn and email-magic-link login paths use the selected realm's session manager (`qid-session/src/api/password.rs:108-121`, `qid-session/src/totp_api.rs:319-333`, `qid-session/src/api/webauthn.rs:288-307`, `qid-session/src/api/webauthn.rs:488-507`, `qid-session/src/email_magic_link.rs:259`). The default browser cookie name is `__Host-qid` (`qid-core/src/config/auth.rs:489-491`), shared by realms unless configured otherwise.
- OIDC RP-initiated logout compares the loaded session realm with the selected logout realm before using its identity and passes that realm to the atomic revoke (`qid-oidc/src/discovery.rs:963-979`). A foreign session is not used as logout identity or cache-invalidated. The validated backchannel `sid` branch passes the issuer-selected realm to `revoke_session`; it only invalidates cache for successful revocation or a session found in that realm (`qid-oidc/src/discovery/logout.rs:276`). The `sub` branch lists sessions by the validated issuer realm and subject and passes that same realm to each atomic revocation (`qid-oidc/src/discovery/logout.rs:292`). It preserves its existing per-session cache invalidation after any non-error result; actual-route scope observation is in `qid-oidc/src/discovery/logout_tests.rs`.
- SAML LogoutRequest and local SAML logout pass the validated endpoint/request realm to scoped revocation after their existing session checks (`qid-saml/src/routes.rs:539`, `qid-saml/src/routes.rs:700`); the File write lock and SQL predicate enforce realm ownership atomically. A repeated same-realm SP LogoutRequest is a success/no-op; this aligns the prior File refusal versus SQL update behavior (`qid-saml/src/routes/logout_tests.rs`). The ordinary admin revoke route passes its path realm to the atomic write after its existing checks (`qid-admin/src/identity.rs:187`); break-glass revoke checks the session realm's tenant then passes that session realm to the atomic write (`qid-admin/src/ops.rs:57`). Both admin callsites have actual-route scope-observation and repeat-call coverage in `qid-admin/src/tests/session_scope.rs`. Repeated same-realm admin revocation is an idempotent success and records an audit event for each authorized request, matching the existing SQL behavior; this intentionally normalizes File's former repeated-call error/no-audit behavior. The local qidc session-revoke command remains an ID-only operator CLI path (`qidc/src/main.rs:808-810`), distinct from realm-selected routes.

Current browser session IDs use 32 OS-random bytes; qidc's session-create CLI uses a server-generated ULID (`qid-session/src/browser.rs:52-65`, `qid-session/src/browser.rs:100-103`, `qidc/src/main.rs:791-806`). No caller-supplied HTTP session-ID creation path was found. The scoped storage-write contract for realm-selected browser operations, OIDC backchannel `sid`/`sub`, ordinary admin revoke and break-glass revoke is that the write does not mutate a session whose realm differs from the realm supplied by the caller. RP logout and SAML also reject foreign sessions before using them as logout identity or revoking them. Cache invalidation remains caller-specific: the `sid` branch confirms ownership on a scoped no-op, while the `sub` branch retains its existing post-write non-error invalidation behavior. These are source-level ownership guarantees, not evidence of a production exploit. The local qidc session-revoke command remains a separate context-free ID-only operation; future inventory slices must be measured against unchanged source caps.

## siem

Model type: `SiemDeliveryRecord`. Owner: realm (`realm_id`, optional; `None` is
the global scope). The delivery ID is the identity
(`qid-storage/migrations/20250630000001_siem_delivery_queue.sql:2`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `upsert_siem_delivery` - `SiemDeliveryRecord` | realm scope (`realm_id`, `None` = global) | record `id` | endpoint URL, payload, attempts, `next_retry_at`, status, `last_error`, `updated_at`; `created_at` is kept from the incumbent on the file path | File: an ID already bound to another realm scope is refused with `Conflict` by `ensure_same_binding` under the write lock (`qid-storage/src/file/siem.rs:10`); the same scope overwrites and keeps the original `created_at` (`qid-storage/src/file/siem.rs:15`, `qid-storage/src/file/siem.rs:20`). SQL: `ON CONFLICT(id) DO UPDATE ... WHERE` the realm scope matches (or both are `NULL`), so a foreign scope updates no row and `ensure_upsert_applied` returns `Conflict` (`qid-storage/src/sql/siem.rs:9`, `qid-storage/src/sql/siem.rs:24`). Both refuse a foreign scope with `Conflict`. | file `qid-storage/src/file/siem.rs:10`; sql `qid-storage/src/sql/siem.rs:9`, `qid-storage/src/sql/siem.rs:24` |
| `mark_siem_delivery_status` - `SiemDeliveryRecord` | realm scope (`realm_id`, `None` = global) in the record; the write is not scope-filtered | record `id` | status, attempts, `next_retry_at`, `last_error`, `updated_at` | File: an unknown ID is `NotFound` (`qid-storage/src/file/siem.rs:76`). SQL: `UPDATE siem_delivery_queue SET ... WHERE id = ?` and no affected row is `NotFound` (`qid-storage/src/sql/siem.rs:93`, `qid-storage/src/sql/siem.rs:104`). Both agree. | file `qid-storage/src/file/siem.rs:76`; sql `qid-storage/src/sql/siem.rs:104` |

Call-site review at commit `3d3c95a`: the worker SIEM delivery job derives an ID that includes the configured realm/global scope, upserts that record with owner-checked semantics, then updates its status (`qid-worker/src/audit.rs:563-590`, `qid-worker/src/audit.rs:659-667`). The redrive job and qidc `SiemDlqRedrive` operator CLI fetch by ID before changing status (`qid-worker/src/audit.rs:719-724`, `qid-worker/src/audit.rs:803-815`, `qidc/src/main.rs:500-520`). A workspace search found no HTTP/API route caller of this status mutation; observed callers are internal worker/CLI queue operations, not tenant-authenticated writes. The storage mutation itself remains ID-only, so keep this as an internal lifecycle contract rather than treating its caller checks as a tenant boundary.

## ssf

Model types: `SsfStreamRecord` and the `ssf_set_replay` record. Owner: realm
(`realm_id`). The stream identity is `(realm_id, stream_id)`
(`qid-storage/migrations/20250628000001_ssf_streams.sql:13`); the replay
identity is `(realm_id, issuer, stream_id, jti)`
(`qid-storage/migrations/20250628000001_ssf_streams.sql:22`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `upsert_ssf_stream` - `SsfStreamRecord` | realm (`realm_id`) | `(realm_id, stream_id)`; the file key is the same pair (`qid-storage/src/file/mod.rs:446`) | delivery JSON, requested events, transmitter issuer, jwks, alg, audience, status, `updated_at` | File: overwrite of the key's map entry, no error (`qid-storage/src/file/ssf.rs:9`). SQL: `ON CONFLICT(realm_id, stream_id) DO UPDATE`, an upsert that never errors (`qid-storage/src/sql/ssf.rs:44`, `qid-storage/src/sql/ssf.rs:47`). Both replace. | file `qid-storage/src/file/ssf.rs:9`; sql `qid-storage/src/sql/ssf.rs:44`, `qid-storage/src/sql/ssf.rs:47` |
| `record_ssf_set_jti` - replay record | realm (`realm_id`) plus issuer and stream | `(realm_id, issuer, stream_id, jti)` | `expires_at` | Both prune records with `expires_at <= now` before admission; an existing JTI returns `false`, while an expired JTI may be reused. File clamps an expiry above `i64::MAX` to `i64::MAX` before storing (`qid-storage/src/file/ssf.rs:64`). SQL uses `ON CONFLICT(realm_id, issuer, stream_id, jti) DO NOTHING` and the affected-row count, binding the expiry clamped to the same signed 64-bit maximum (`qid-storage/src/sql/ssf.rs:124`, `qid-storage/src/sql/ssf.rs:135`). This avoids wrapping an extreme unsigned expiry into a negative SQL timestamp and reopening replay admission. | file `qid-storage/src/file/ssf.rs:64`; sql `qid-storage/src/sql/ssf.rs:124` |
| `delete_ssf_stream` (delete) | realm (`realm_id`) | `(realm_id, stream_id)` | none, removal | File: the key is removed and a boolean reports whether it existed (`qid-storage/src/file/ssf.rs:41`). SQL: `DELETE ... WHERE realm_id = ? AND stream_id = ?` reported as a boolean (`qid-storage/src/sql/ssf.rs:100`, `qid-storage/src/sql/ssf.rs:106`). Both are realm-scoped. | file `qid-storage/src/file/ssf.rs:41`; sql `qid-storage/src/sql/ssf.rs:100` |

## token

Model types: `AuthorizationCode`, `TokenFamily`, `AccessToken`, `ParRequest`,
`DeviceAuthorizationGrant`, `BackchannelAuthenticationGrant`. These are
token/replay-scoped records: the owner is the realm, client and user the
record is bound to, and the identity is the opaque handle the caller presents.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_authorization_code` - `AuthorizationCode` | realm + client + user (`realm_id`, `client_id`, `user_id`) | `code_hash` (primary key, `qid-storage/migrations/20250101000001_initial_schema.sql:87`) | `used`, `expires_at` | File: under the exclusive store lock, a taken `code_hash` is refused with `Storage` before mutation and the incumbent is preserved (`qid-storage/src/file/token.rs::create_authorization_code`). SQL: plain `INSERT` with `code_hash` as primary key, so a repeated hash is a unique violation surfaced as `Storage` (`qid-storage/src/sql/token.rs:17`). Both refuse without changing the incumbent. | file `qid-storage/src/file/token.rs::create_authorization_code`; sql `qid-storage/src/sql/token.rs:17`; contract `qid-storage/tests/authorization_code_scope.rs` |
| `mark_authorization_code_used(&AuthorizationCode)` - `AuthorizationCode` | required realm + client + user; identity is `code_hash` plus the matching owner | `code_hash` + matching `realm_id`, `client_id`, `user_id` | `used` (one-shot) | File: checks code hash and realm/client/user under the exclusive write lock; a missing or foreign record is `NotFound`, and an already used same-owner record is `Conflict` (`qid-storage/src/file/token.rs:28-44`). SQL: pre-reads by code hash, then checks realm/client/user in code (`owned_code`; missing/foreign is `NotFound`) and validates reuse (`BadRequest` if the pre-read sees an already-used code). It then executes a static owner-bound `UPDATE ... WHERE code_hash = ? AND realm_id = ? AND client_id = ? AND user_id = ? AND used = 0`. On zero affected rows, it re-reads and returns `NotFound` for a missing/foreign replacement or `Conflict` for an existing same-owner code (`qid-storage/src/sql/token.rs:6-13`, `qid-storage/src/sql/token.rs:59-75`). A SQL concurrent loser gets `BadRequest` if its pre-read sees the winner's update, or `Conflict` if both pre-reads see unused and its conditional update loses; File serializes both attempts and returns `Conflict` for the used code. Both enforce one-shot consumption, but exact error classification depends on backend and interleaving (`qid-storage/src/domain/mod.rs:44-56`). | trait `qid-storage/src/traits.rs::TokenRepository::mark_authorization_code_used`; file `qid-storage/src/file/token.rs:28-44`; sql `qid-storage/src/sql/token.rs:6-13`, `qid-storage/src/sql/token.rs:59-75`; contract `qid-storage/tests/authorization_code_scope.rs:46-161`; grant `qid-oauth/src/endpoints/token_grant.rs:27-70` |
| `create_token_family` - `TokenFamily` | realm + client + user (`realm_id`, `client_id`, `user_id`) | record `id` (primary key, `qid-storage/migrations/20250101000001_initial_schema.sql:104`) | `current_refresh_hash`, scopes, `revoked` | File: under the immediate save lock, or only the shared write lock in interval mode, a taken record ID is refused with `Storage` before mutation and the incumbent is preserved (`qid-storage/src/file/token.rs::create_token_family`). SQL: plain `INSERT` with `id` as primary key, so a repeated ID is a unique violation surfaced as `Storage` (`qid-storage/src/sql/token.rs:78`). Both refuse without changing the incumbent. | file `qid-storage/src/file/token.rs::create_token_family`; sql `qid-storage/src/sql/token.rs:78`; contract `qid-storage/tests/token_family_scope.rs` |
| `update_token_family_refresh_hash(id, realm_id, ...)` - `TokenFamily` | required realm; family also binds client + user | record `id` + matching `realm_id` | `current_refresh_hash`, `refresh_expires_at` | File: checks the owner under the exclusive write lock before rotation validation or mutation; missing/foreign families are `NotFound`, while same-realm stale/reused hashes and revoked families retain `Conflict`. SQL: one static update predicates on ID, realm, expected hash, non-revoked state and a changed hash; zero-row classification checks realm before same-realm rotation validation, so missing/foreign IDs (including equal-hash calls) are `NotFound`, never reuse conflicts. Both preserve the full family on an owner mismatch. | trait `qid-storage/src/traits.rs::TokenRepository::update_token_family_refresh_hash`; file `qid-storage/src/file/token.rs`; sql `qid-storage/src/sql/token.rs`; contract `qid-storage/tests/token_family_scope.rs` |
| `revoke_token_family(id, realm_id)` - `TokenFamily` | required realm at mutation; family also binds client + user | record `id` + matching `realm_id` | `revoked` (monotonic) | File: `map_write` checks the realm under its exclusive store lock and sets `revoked` monotonically; missing/foreign records keep all fields unchanged. `map_write` still calls `save` on this no-op: Immediate mode flushes the store and may return a persistence error, while Interval mode marks it dirty. SQL: static `UPDATE token_families SET revoked = 1 WHERE id = $1 AND realm_id = $2`; zero affected rows are ignored and return `Ok(())`. Both preserve every field for missing/foreign IDs, accept repeated same-realm revocation, and cannot revoke another realm's family. | file `qid-storage/src/file/token.rs:130-138`, `qid-storage/src/file/mod.rs:230-238`, `qid-storage/src/file/mod.rs:316-323`; sql `qid-storage/src/sql/token.rs:157-165`; contract `qid-storage/tests/token_family_scope.rs:77-96`; reuse caller `qid-oauth/src/endpoints/token_grant.rs:312-319`; RFC 7009 caller `qid-oauth/src/endpoints/revoke.rs:180-196` |
| `create_access_token` - `AccessToken` | realm + client + user + family (`realm_id`, `client_id`, `user_id`, `family_id`) | `jti` (primary key, `qid-storage/migrations/20250101000001_initial_schema.sql:116`) | `revoked` | File: under the exclusive store lock, a taken `jti` is refused with `Storage` before mutation and the incumbent is preserved (`qid-storage/src/file/token.rs::create_access_token`). SQL: plain `INSERT` with `jti` as primary key, so a repeated JTI is a unique violation surfaced as `Storage` (`qid-storage/src/sql/token.rs:202`). Both refuse without changing the incumbent. | file `qid-storage/src/file/token.rs::create_access_token`; sql `qid-storage/src/sql/token.rs:202`; contract `qid-storage/tests/access_token_scope.rs` |
| `revoke_access_token` - `AccessToken` | realm + client + user + family | `jti` | `revoked` | Requires the validated realm: File's `map_write` checks JTI + realm under the exclusive store lock and sets `revoked` monotonically. Unknown JTI or wrong realm leaves all token fields unchanged, but `map_write` still calls `save`: Immediate mode flushes the store and may return a persistence error, while Interval mode marks it dirty. SQL uses static `UPDATE access_tokens SET revoked = 1 WHERE jti = $1 AND realm_id = $2`; zero affected rows are ignored and return `Ok(())`. Same-realm repeated revocation changes no other fields. OAuth checks stored client + realm first, logs mismatches, then passes the authenticated client realm; RFC 7009 unknown/mismatch responses remain unchanged. | file `qid-storage/src/file/token.rs:175-182`, `qid-storage/src/file/mod.rs:230-238`, `qid-storage/src/file/mod.rs:316-323`; sql `qid-storage/src/sql/token.rs:241-249`; route `qid-oauth/src/endpoints/revoke.rs:143-168`; contracts `qid-storage/tests/access_token_scope.rs:32-94`, `qid-oauth/src/endpoints/revoke/tests.rs:146-208` |
| `store_par_request` - `ParRequest` | realm + client (`realm_id`, `client_id`) | `request_uri` (global primary key, `qid-storage/migrations/20250101000001_initial_schema.sql:162-169`) | `used`, `expires_at` | File: `insert_new` rejects a repeated `request_uri` key under the exclusive store lock with `Conflict`, before insertion or save (`qid-storage/src/file/token.rs:184-186`, `qid-storage/src/file/insert.rs:72-96`, `qid-storage/src/file/insert.rs:100-108`). SQL: `INSERT ... ON CONFLICT (request_uri) DO NOTHING`; `ensure_upsert_applied` maps zero rows to `Conflict` (`qid-storage/src/sql/token.rs:251-268`). The URI key is global, so a repeat conflicts even with a different realm/client; both preserve the incumbent's owner, payload and consumed state (`qid-storage/tests/ownership_contract.rs:392-398`, `qid-storage/tests/support/contracts/clients.rs:337`). The PAR endpoint creates the record before returning `201 Created`, and passes storage errors to `error_response` (`qid-resource/src/par.rs:87-112`). | file `qid-storage/src/file/token.rs:184-186`, `qid-storage/src/file/insert.rs:72-108`; sql `qid-storage/src/sql/token.rs:251-268`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:162-169`; contract `qid-storage/tests/ownership_contract.rs:392-398`, `qid-storage/tests/support/contracts/clients.rs:337`; caller `qid-resource/src/par.rs:87-112` |
| `mark_par_request_used` - `ParRequest` | realm + client | `request_uri` | `used` (one-shot) | File: an unknown URI is `NotFound` and an already used request is `Conflict`, checked under the exclusive write lock (`qid-storage/src/file/token.rs:194-209`). SQL: a conditional `UPDATE` consumes only an unused request; after zero affected rows it reads by URI and returns `NotFound` if absent, otherwise `Conflict` (`qid-storage/src/sql/token.rs:280-294`). Thus sequential missing and replay outcomes agree. A concurrent insertion between the update and lookup can be observed as an incumbent and classified `Conflict`. | file `qid-storage/src/file/token.rs:194-209`; sql `qid-storage/src/sql/token.rs:280-294`; contract `qid-storage/tests/ownership_contract.rs:385-390`; call sites `qid-oidc/src/provider.rs:194`, `qid-oidc/src/provider.rs:653` |
| `store_device_authorization_grant` - `DeviceAuthorizationGrant` | realm + client (+ user once approved) | `device_code_hash` (primary key; `user_code` is globally unique, `qid-storage/migrations/20250101000001_initial_schema.sql:174-176`) | `approved_at`, `consumed`, `last_poll_at`, `poll_interval_seconds` | File: `insert_new` checks the device-code hash first, then the globally unique user code, under the exclusive store lock; either collision returns `Conflict` before mutation or save (`qid-storage/src/file/token.rs:212-218`, `qid-storage/src/file/insert.rs:72-96`, `qid-storage/src/file/insert.rs:111-121`). SQL: `INSERT ... ON CONFLICT DO NOTHING` covers both the primary key and unique user code; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/token.rs:297-323`). The shared File/SQLite contract test exercises both collision keys after approving, polling and consuming the incumbent: a duplicate hash preserves owner, payload and lifecycle fields, while a duplicate user code leaves its new hash absent and the incumbent lifecycle intact (`qid-storage/tests/ownership_contract.rs:400-406`, `qid-storage/tests/support/contracts/grants.rs`). The OAuth device-authorization endpoint creates and stores the grant before returning the device response (`qid-oauth/src/endpoints/device_flow.rs:105-122`). | file `qid-storage/src/file/token.rs:212-218`, `qid-storage/src/file/insert.rs:72-96`, `qid-storage/src/file/insert.rs:111-121`; sql `qid-storage/src/sql/token.rs:297-323`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:174-176`; contract `qid-storage/tests/ownership_contract.rs:400-406`, `qid-storage/tests/support/contracts/grants.rs`; caller `qid-oauth/src/endpoints/device_flow.rs:105-122` |
| `approve_device_authorization_grant` - `DeviceAuthorizationGrant` | realm + client (+ user once approved) | `user_code` (globally unique, `qid-storage/migrations/20250101000001_initial_schema.sql:174`) | `user_id`, `approved_at` | File: the grant is looked up by `user_code` under the exclusive store lock; an unknown code is `NotFound`, multiple legacy matches return `Conflict` without mutation, and a grant that already has `user_id` or `approved_at` is `Conflict` without a write (`qid-storage/src/file/token.rs:244-265`). SQL: a guarded `UPDATE device_authorization_grants SET user_id = $1, approved_at = $2 WHERE user_code = $3 AND user_id IS NULL AND approved_at IS NULL` succeeds only for a pending grant; zero affected rows are classified as `NotFound` if the code is absent and `Conflict` if it was already approved (`qid-storage/src/sql/token.rs:352-384`). Both bind the first approver once: a second approval leaves the incumbent unchanged and does not reset `consumed`. The shared File/SQL contract test covers first approval, a conflicting second approval and an unknown code (`qid-storage/tests/ownership_contract.rs:590`, `qid-storage/tests/support/contracts/grants.rs:351`). | file `qid-storage/src/file/token.rs:244-265`; sql `qid-storage/src/sql/token.rs:352-384`; contract `qid-storage/tests/ownership_contract.rs:590`, `qid-storage/tests/support/contracts/grants.rs:351`; caller `qid-oauth/src/endpoints/device_flow.rs:399-401` |
| `record_device_authorization_poll` - `DeviceAuthorizationGrant` | realm + client (+ user once approved) | `device_code_hash` | `last_poll_at`, `poll_interval_seconds` | File: updates both poll fields when the hash exists; when absent, the map is unchanged, but `map_write` still calls `save` (Immediate mode flushes and Interval mode marks the store dirty). SQL: `UPDATE device_authorization_grants SET last_poll_at = $1, poll_interval_seconds = $2 WHERE device_code_hash = $3`; it ignores the affected-row count and returns `Ok(())`, so a missing hash changes no row. | file `qid-storage/src/file/token.rs:267-280`, `qid-storage/src/file/mod.rs:230-238`, `qid-storage/src/file/mod.rs:316-323`; sql `qid-storage/src/sql/token.rs:373-388`; poll route `qid-oauth/src/endpoints/device_flow.rs:465` |
| `consume_backchannel_authentication_grant` - `BackchannelAuthenticationGrant` | realm + client + user | `auth_req_id_hash` | `consumed` (one-shot) | File: an unknown grant is `NotFound` (`qid-storage/src/file/token.rs:363`) and an already consumed grant is `Conflict` (`qid-storage/src/file/token.rs:367`). SQL: `UPDATE ... WHERE auth_req_id_hash = ? AND consumed = 0` and no affected row is `Conflict` (`qid-storage/src/sql/token.rs:485`, `qid-storage/src/sql/token.rs:496`). The replayed case agrees; the unknown-ID case differs (`NotFound` against `Conflict`). | file `qid-storage/src/file/token.rs:363`, `qid-storage/src/file/token.rs:367`; sql `qid-storage/src/sql/token.rs:496` |
| `consume_device_authorization_grant` - `DeviceAuthorizationGrant` | realm + client + user | `device_code_hash` | `consumed` (one-shot) | File: an unknown hash is `NotFound` and an already consumed grant is `Conflict`, checked under the write lock (`qid-storage/src/file/token.rs:282-296`). SQL: `UPDATE device_authorization_grants SET consumed = 1 WHERE device_code_hash = $1 AND consumed = 0`; zero affected rows are mapped to `Conflict` by `ensure_upsert_applied` (`qid-storage/src/sql/token.rs:391-401`). Replays agree; a missing hash is `NotFound` in File but `Conflict` in SQL. The OIDC caller maps a missing grant or previously observed expired/consumed code to protocol errors and validates client, user/realm and grant target before calling consume; the atomic storage operation remains the final one-shot guard for concurrent redeems (`qid-oauth/src/endpoints/device_flow.rs:337-406`). | file `qid-storage/src/file/token.rs:282-296`; sql `qid-storage/src/sql/token.rs:391-401`; shared contract `qid-storage/tests/ownership_contract.rs:401`, `qid-storage/tests/support/contracts/governance.rs:601`; SQL CRUD `qid-storage/tests/sql_repository/identity.rs:586`; caller `qid-oauth/src/endpoints/device_flow.rs:337-406` |
| `store_backchannel_authentication_grant` - `BackchannelAuthenticationGrant` | realm + client + user (the CIBA caller resolves `login_hint` in the client realm and stores `user_id` before approval; approval can replace it) | `auth_req_id_hash` (primary key, `qid-storage/migrations/20250101000001_initial_schema.sql:190-202`) | `approved_at`, `consumed`, `last_poll_at`, `poll_interval_seconds` | File: `insert_new` rejects a duplicate hash under the exclusive store lock with `Conflict` before insertion or save (`qid-storage/src/file/token.rs:300-306`, `qid-storage/src/file/insert.rs:72-96`, `qid-storage/src/file/insert.rs:124-132`). SQL: `INSERT ... ON CONFLICT (auth_req_id_hash) DO NOTHING`; `ensure_upsert_applied` maps zero affected rows to `Conflict` (`qid-storage/src/sql/token.rs:404-435`). The shared File/SQLite contract test consumes an approved, polled incumbent, then confirms a duplicate hash with a different owner and payload returns `Conflict` and preserves the incumbent owner, payload, expiry, approval, consumed, and poll state (`qid-storage/tests/ownership_contract.rs:409-414`, `qid-storage/tests/support/contracts/grants.rs:90`). CIBA issuance resolves the user from the realm-scoped `login_hint`, stores the hash with `user_id: Some(...)` and `approved_at: None`, and only returns the response after storage succeeds (`qid-oauth/src/endpoints/ciba.rs:122-167`). | file `qid-storage/src/file/token.rs:300-306`, `qid-storage/src/file/insert.rs:72-96`, `qid-storage/src/file/insert.rs:124-132`; sql `qid-storage/src/sql/token.rs:404-435`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:190-202`, `qid-storage/migrations/20250618000026_ciba_polling.sql:1-2`, `qid-storage/migrations/20261026000001_grant_targets.sql:5-6`; contract `qid-storage/tests/ownership_contract.rs:409-414`, `qid-storage/tests/support/contracts/grants.rs:90`; caller `qid-oauth/src/endpoints/ciba.rs:122-167` |
| `approve_backchannel_authentication_grant` - `BackchannelAuthenticationGrant` | realm + client (+ user once approved) | `auth_req_id_hash` | `user_id`, `approved_at` | File: the grant is looked up by `auth_req_id_hash`, and an unknown hash is `NotFound`; approval replaces `user_id` and `approved_at` only (`qid-storage/src/file/token.rs:317-333`). SQL: `UPDATE backchannel_authentication_grants SET user_id = $1, approved_at = $2 WHERE auth_req_id_hash = $3`; zero affected rows are `NotFound` via `ensure_row_present` (`qid-storage/src/sql/token.rs:457-468`). Both update only the two approval fields, so reapproval does not reset `consumed`; both classify a missing hash as `NotFound`. The CIBA approval route fetches the grant, checks the requested subject and browser session, then calls this method (`qid-oauth/src/endpoints/ciba.rs:187-218`). | file `qid-storage/src/file/token.rs:317`; sql `qid-storage/src/sql/token.rs:451`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:190-202`; contract `qid-storage/tests/ownership_contract.rs:408-414`; SQL CRUD `qid-storage/tests/sql_repository/credentials_grants_tokens.rs:140`; CIBA flow `qid-oauth/tests/token_flows/code_refresh.rs:405` |
| `record_backchannel_authentication_poll` - `BackchannelAuthenticationGrant` | realm + client (+ user once approved) | `auth_req_id_hash` | `last_poll_at`, `poll_interval_seconds` | File: updates both poll fields when the hash exists; when absent, the map is unchanged, but `map_write` still calls `save` (Immediate mode flushes and Interval mode marks the store dirty). SQL: `UPDATE backchannel_authentication_grants SET last_poll_at = $1, poll_interval_seconds = $2 WHERE auth_req_id_hash = $3`; it ignores the affected-row count and returns `Ok(())`, so a missing hash changes no row. The CIBA caller resolves the grant and checks expiry, consumed state and client before pending grants reach the poll write (`qid-oauth/src/endpoints/ciba.rs:402`, `qid-oauth/src/endpoints/ciba.rs:539`). | file `qid-storage/src/file/token.rs:336-352`, `qid-storage/src/file/mod.rs:230-238`, `qid-storage/src/file/mod.rs:316-323`; sql `qid-storage/src/sql/token.rs:472-487`; shared contract `qid-storage/tests/ownership_contract.rs:409-413`, `qid-storage/tests/support/contracts/grants.rs:90`; SQL CRUD `qid-storage/tests/sql_repository/credentials_grants_tokens.rs:109`; CIBA flow `qid-oauth/tests/token_flows/code_refresh.rs:405` |

Current token revocation and rotation call-site inventory:
- OAuth access-token revocation authenticates its client, checks the stored
  token's client and realm, and passes the authenticated client's realm to the
  storage write (`qid-oauth/src/endpoints/revoke.rs`). File and SQL enforce
  JTI + realm atomically; RFC 7009 responses and mismatch logging are retained.
- The OAuth refresh-token revocation helper checks the signed audience and the
  loaded family's client and realm, then passes that realm to the required-realm
  `revoke_token_family` write.
- The admin `revoke_token_family_handler` checks the loaded family against the
  path realm, then passes that realm into storage before its existing audit
  (`qid-admin/src/identity.rs`). Its route-observation test checks exact write
  arguments, refused requests, repeat same-realm responses and audit entries.
- Refresh-token rotation checks the authenticated client, family client/realm
  and expected refresh hash, then passes the authenticated client's validated
  realm to `update_token_family_refresh_hash`. File checks under its write lock;
  SQL includes the realm in the atomic update predicate. A wrong-realm or missing
  result stays on the generic invalid-token path and cannot enter the reuse
  revocation branch. Actual grant-callsite observation and File/SQLite complete-
  family contract tests are in `qid-oauth/src/endpoints/token_grant_rotation_tests.rs`
  and `qid-storage/tests/token_family_scope.rs`. The separate reuse branch still
  calls `revoke_reused_family`, which passes the loaded family realm to the
  atomic revoke and retains the existing metric, warning and unauthorized response.

Access-token revocation, token-family revocation and token-family rotation now
require and enforce realm ownership at their writes; none relies on the caller's
pre-read alone. New access-token JTIs and family IDs are generated with
`generate_jti` (ULIDs), not supplied by these routes
(`qid-oauth/src/endpoints/token_issue.rs`); these are storage-contract hardening
slices, not evidence of a production exploit.

The one-use redemption writes are reached through handle lookups and
validation: authorization-code redemption checks expiry, use, redirect, client,
realm and PKCE before marking the code used; PAR resolution checks expiry/use
and the merged client ID against the stored request before consumption;
device approval checks the approving user's realm, and device and CIBA
redemption check client, grant/user realm and target before consuming them
(`qid-oauth/src/endpoints/token_grant.rs:21-68`,
`qid-oidc/src/provider.rs:589-654`, `qid-oauth/src/endpoints/device_flow.rs:280-314,329-406`,
`qid-oauth/src/endpoints/ciba.rs:366-444`). These token operations preserve their existing owner validation and one-use behavior.

## user

Model types: `User`, `PasswordCredential`. Owner: realm (`realm_id`); the
password credential is owned by the user (`user_id`). The users table
declares `UNIQUE(realm_id, email)`
(`qid-storage/migrations/20250101000001_initial_schema.sql:21`) and the
password credential table is keyed by `user_id`
(`qid-storage/migrations/20250101000001_initial_schema.sql:25`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_user` - `User` | realm (`realm_id`) | record `id`; the schema also names a user by `(realm_id, email)` | email, `email_verified`, display name, `failed_login_attempts`, `locked_until`, `org` | File: `insert_new` refuses a taken record ID and a taken email in the realm with `Conflict` under the exclusive write lock, and the incumbent user is left unchanged (`qid-storage/src/file/user.rs:9`, `qid-storage/src/file/insert.rs:71`, `qid-storage/src/file/insert.rs:23`). SQL: the insert carries `ON CONFLICT DO NOTHING`, so the primary key and the `UNIQUE(realm_id, email)` index refuse the duplicate inside the insert, and the zero-row result becomes a `Conflict` that names the taken key (`qid-storage/src/sql/user.rs:13`, `qid-storage/src/sql/user.rs:26`, `qid-storage/src/sql/user.rs:32`). Absent emails do not collide. Both refuse with `Conflict`; the same email in another realm names another user and is allowed. | file `qid-storage/src/file/user.rs:9`, `qid-storage/src/file/insert.rs:71`, `qid-storage/src/file/insert.rs:23`; sql `qid-storage/src/sql/user.rs:13`; schema `qid-storage/migrations/20250101000001_initial_schema.sql:21` |
| `update_user` - `User` | optional expected realm; record owner `realm_id` remains immutable | record `id` | email, `email_verified`, display name, `failed_login_attempts`, `locked_until`, `org`, `updated_at` | With an expected realm, File checks the incumbent under its write lock and SQL filters the atomic update by realm; missing or foreign users return `NotFound` unchanged. Without one, File retains its missing-user upsert and SQL its missing-user no-op. Both preserve the incumbent realm and refuse same-realm email conflicts. The admin directory supplies its authorized path realm; password authentication supplies the realm used for credential lookup; context-free callers use `None`. | file `qid-storage/src/file/user.rs:67-83`; sql `qid-storage/src/sql/user.rs:159-185`; trait `qid-storage/src/traits.rs:119`; admin route `qid-admin/src/directory.rs:311`; password auth `qid-session/src/auth.rs:172`, `qid-session/src/auth.rs:229`, `qid-session/src/auth.rs:255` |
| `delete_user` (delete) | optional expected realm (`realm_id`) | record `id` | removal of the user and live authentication state | A supplied realm must match the current owner; missing and wrong-owner users return `NotFound` without mutation. File checks before removing the user and its sessions, codes, families, tokens, credentials, devices, push and CIAM state, plus all grants carrying that user ID, under the write lock. SQL uses a predicate-checked no-op `UPDATE` to hold the matching user row/write lock in the transaction, then removes direct and session/family-linked codes, tokens and families plus every device-authorization and backchannel grant with this `user_id` (regardless of approval state) before deleting the user and cascading its other owned rows. Grants with no `user_id` (including pending grants), unrelated token subjects and audit history survive. `None` remains unrestricted and idempotently cleans orphaned state. | file `qid-storage/src/file/user.rs:57`, `qid-storage/src/file/user.rs:64`, `qid-storage/src/file/user.rs:110`; sql `qid-storage/src/sql/user.rs:125`, `qid-storage/src/sql/user.rs:128`, `qid-storage/src/sql/user.rs:140`, `qid-storage/src/sql/user.rs:147`; migration `qid-storage/migrations/20250630000012_user_authentication_lifecycle.sql` |
| `store_password_credential` - `PasswordCredential` | user (`user_id`) | `user_id` (primary key) | hash, algorithm | File: overwrite of the map entry, no error (`qid-storage/src/file/user.rs:91`). SQL: `ON CONFLICT(user_id) DO UPDATE`, an upsert that never errors (`qid-storage/src/sql/user.rs:75`). Both replace. | file `qid-storage/src/file/user.rs:91`; sql `qid-storage/src/sql/user.rs:75` |
| `update_password_credential_in_realm` - `PasswordCredential` | expected realm through current user (`realm_id`, `user_id`) | existing credential `user_id` | hash, algorithm | Update-only rehash: File checks the current user's realm and incumbent credential under one exclusive write lock before replacement. SQL uses one static `UPDATE` with a user/realm `EXISTS` predicate; zero affected rows is `NotFound`. Both refuse missing/foreign users or missing credentials without insertion or mutation. | file `qid-storage/src/file/user.rs` (`update_password_credential_in_realm`); sql `qid-storage/src/sql/user.rs` (same method); trait `qid-storage/src/traits.rs` (`UserRepository`) |

Password authentication rehash calls `update_password_credential_in_realm` with
the realm used to select the user. The unscoped `store_password_credential`
upsert remains unchanged for setup/CLI and fixtures; it is not used by rehash.
The SQL cross-realm delete/recreate boundary depends on the existing credential
foreign key's `ON DELETE CASCADE`
(`qid-storage/migrations/20250101000001_initial_schema.sql:25`) and the immutable
incumbent realm in `update_user`. A rehash that updates before deletion is
removed with the old user; one that reaches the replacement cannot update its
credential with the old realm. File checks the same boundary under its write
lock. This is not general authentication linearizability or a same-realm
credential compare-and-swap: same-realm password replacement or ID reuse is
outside this guard. File/SQLite contract coverage is in
`qid-storage/tests/password_credential_scope.rs`; normal progressive rehash
remains covered in `qid-session/src/auth.rs`.


## vc

Model type: `VcCredentialStatusRecord`. Owner: realm and subject
(`realm_id`, `subject`); the identity is the credential ID (primary key,
`qid-storage/migrations/20250618000027_vc_credential_statuses.sql:2`).

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `store_vc_credential_status` - `VcCredentialStatusRecord` | realm + subject (`realm_id`, `subject`) | credential `credential_id` | `revoked`, `revocation_reason`, `revoked_at` | File: an existing credential ID is refused with `Storage` before the write (`qid-storage/src/file/vc.rs:9`, `qid-storage/src/file/vc.rs:13`). SQL: plain `INSERT` with `credential_id` as primary key, so a duplicate credential ID is a unique violation surfaced as `Storage` (`qid-storage/src/sql/vc.rs:9`, `qid-storage/src/sql/row.rs:10`). Both refuse a duplicate with `Storage`. | file `qid-storage/src/file/vc.rs:9`; sql `qid-storage/src/sql/vc.rs:9` |
| `revoke_vc_credential` - `VcCredentialStatusRecord` | realm + subject | credential `credential_id` | `revoked`, `revocation_reason`, `revoked_at` | File: an unknown credential ID is `NotFound` (`qid-storage/src/file/vc.rs:40`). SQL: `UPDATE ... WHERE credential_id = ?` and no affected row is `NotFound` (`qid-storage/src/sql/vc.rs:47`, `qid-storage/src/sql/vc.rs:56`). Both agree. | file `qid-storage/src/file/vc.rs:40`; sql `qid-storage/src/sql/vc.rs:56` |

## workload

Model types: `WorkloadIdentity`, `WorkloadCertificate`. This family is the
migrated prototype of the ownership contract.

| write | owner key | identity key | mutable fields | same-owner collision | enforcement (file:line) |
|---|---|---|---|---|---|
| `create_workload_identity` - `WorkloadIdentity` | realm (`realm_id`) | SPIFFE ID (`spiffe_id`), unique per realm (`qid-storage/migrations/20250702000001_workload_identities_spiffe_unique.sql:4`); the record `id` names the same identity | description, trust domain, authorities | File: a second identity for one SPIFFE ID in the realm is refused with `BadRequest` under the store's exclusive write lock (`qid-storage/src/file/workload.rs:17`, `qid-storage/src/file/workload.rs:20`); an incumbent ID bound to another `(realm, spiffe_id)` is refused with `Conflict` (`qid-storage/src/file/workload.rs:9`); the same identity under the same ID overwrites (`qid-storage/src/file/workload.rs:24`). SQL: the unique violation on `(realm_id, spiffe_id)` is mapped to `BadRequest` inside the insert (`qid-storage/src/sql/workload.rs:26`, `qid-storage/src/sql/workload.rs:27`); the upsert's `WHERE` predicate covers the same `(realm, spiffe_id)`, so an ID bound to another identity updates no row and `ensure_upsert_applied` returns `Conflict` (`qid-storage/src/sql/workload.rs:14`, `qid-storage/src/sql/workload.rs:15`, `qid-storage/src/sql/workload.rs:33`). Both refuse a second identity for one SPIFFE ID with `BadRequest` and a foreign binding with `Conflict`. | file `qid-storage/src/file/workload.rs:9`, `qid-storage/src/file/workload.rs:17`; sql `qid-storage/src/sql/workload.rs:14`, `qid-storage/src/sql/workload.rs:26`, `qid-storage/src/sql/workload.rs:33` |
| `delete_workload_identity` (delete) | realm (`realm_id`) | record `id` | none, removal | File: an identity of another realm or an unknown ID is `NotFound` under the write lock (`qid-storage/src/file/workload.rs:62`, `qid-storage/src/file/workload.rs:67`). SQL: `DELETE ... WHERE realm_id = ? AND id = ?` and no affected row is `NotFound` (`qid-storage/src/sql/workload.rs:69`, `qid-storage/src/sql/workload.rs:76`). Both agree. | file `qid-storage/src/file/workload.rs:62`, `qid-storage/src/file/workload.rs:67`; sql `qid-storage/src/sql/workload.rs:69`, `qid-storage/src/sql/workload.rs:76` |
| `store_workload_certificate` - `WorkloadCertificate` | realm + workload (`realm_id`, `workload_id`); the referenced identity must exist and match | record `id`; the thumbprint `x5t_s256` is unique per realm (`qid-storage/migrations/20250618000034_workload_certificates.sql:17`) | serial number, CSR, certificate PEM, `revoked_at`, validity dates | File: a missing workload or realm/SPIFFE mismatch is `BadRequest` (`qid-storage/src/file/workload.rs:81-91`); an incumbent ID bound to another `(realm, workload, spiffe_id)` is `Conflict` (`qid-storage/src/file/workload.rs:92-103`); a duplicate realm/thumbprint is `BadRequest` under the exclusive write lock (`qid-storage/src/file/workload.rs:104-111`). SQL: missing workload or realm/SPIFFE mismatch is `BadRequest` (`qid-storage/src/sql/workload.rs:88-97`); the unique index is the atomic thumbprint check and its violation maps to `BadRequest` in the write (`qid-storage/src/sql/workload.rs:98-125`); the identity-qualified upsert predicate and `ensure_upsert_applied` return `Conflict` for a foreign ID (`qid-storage/src/sql/workload.rs:101`, `qid-storage/src/sql/workload.rs:126-128`). Both refuse the same cases with the same classifiers. | file `qid-storage/src/file/workload.rs:92-111`; sql `qid-storage/src/sql/workload.rs:98-128` |
| `revoke_workload_certificate` - `WorkloadCertificate` | realm (`realm_id`) | record `id` | `revoked_at` | Both backends: an unknown ID or a certificate in another realm is `NotFound` (File lookup `qid-storage/src/file/workload.rs:145-153`; SQL guarded update and lookup `qid-storage/src/sql/workload.rs:167-195`). A timestamp before `issued_at` returns `BadRequest` and leaves the incumbent unchanged (`qid-core/src/models/workload.rs:65-70`; File validates before replacement at `qid-storage/src/file/workload.rs:154-156`; SQL checks after the guarded update at `qid-storage/src/sql/workload.rs:179-199`). File updates a validated clone under the write lock; SQL uses a static unsigned-order predicate then classifies zero-row results with a readback. Valid timestamps may set or replace `revoked_at`; identical retries succeed, so the contract does not make revocation terminal per ID (`qid-storage/src/file/workload.rs:154-158`, `qid-storage/src/sql/workload.rs:152-199`). | file `qid-storage/src/file/workload.rs:145-158`; sql `qid-storage/src/sql/workload.rs:152-199`; shared contract `qid-storage/tests/sql_repository/migrations.rs:98` |

Push login resend timestamps are strictly increasing within the original at-most
600-second lifetime, at least one second apart, and validated against immutable
initial admission metadata. Quota counting validates each matching lifecycle row
whose expiry can contain an in-window resend, counting its initial admission and
each resend timestamp separately. Login cleanup retains rows until immutable
`expires_at < now - 86400`; registration cleanup still uses original issuance
and pending expiry. This conservatively retains all possible resend evidence.

Device and CIBA grant creation also persists immutable `resource` and resolved
`audience` vectors with `scopes`, client and realm. File serialization and SQL
migration `20261026000001_grant_targets` default legacy target vectors to empty.
Approval, poll updates and consumption do not replace any target or scope field;
create-only conflicts cannot rewrite this authorization context.
