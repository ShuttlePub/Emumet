# P1 home links (L1)

L1 implements the owner-facing ledger only. It does **not** enable inbox relay acceptance,
create relay jobs/quarantine, start a relay worker, or change Profile delivery. The host's
emumet-post-relay v1 contract remains canonical; this document describes implementation choices.

## API and configuration

JWT and the existing optional `X-Organization-Id` context protect:

- `POST /api/v1/profiles/{profile_nanoid}/links`: `{ "origin": "https://home.example", "trust_mode": 3 }`.
  201 new, 200 same normalized active home, 409 another active home/ownership conflict.
  Only mode 3 is supported (other modes: 422); malformed/non-allowed origins: 400.
- `GET`, `PATCH` and `DELETE` of `/api/v1/profiles/{profile_nanoid}/links[/{link_id}]` are the link
  management API of U5 (see "Link management" below). `POST` and `trust_mode` were removed by U1.
  An old ID never targets a newly registered home. Failed DB work never returns 204.

`POST_RELAY_ALLOWED_ORIGINS` is a JSON string array, e.g.
`["https://home.example","https://other.example:8443"]`. Unset/[] denies registration;
invalid configuration fails startup. Origins are HTTPS, IDNA/lowercase normalized, default port
removed, and matched exactly (no wildcard/subdomain expansion). Only absent/root paths are
accepted; userinfo/query/fragment, internal IP literals and non-public DNS answers are rejected.
DNS resolution occurs **before** opening the mutation transaction. No registration HTTP probe is
made. `HomeOriginAllowlist::prepare_operation` constructs a no-proxy, redirect-free client pinned
to all validated addresses; S1 must call it again for the **actual** HTTP operation, not reuse a
registration-time DNS approval. Removing an origin/eligibility failure does not unlink the ledger:
S1 treats it as policy hold, rechecking owner/link/deadline on recovery without extending deadlines.

A Profile need not have its one-time username yet to register a home. This was confirmed by the
parent in question-2e1578885ec63c95572a82436f587b2e: registration requires an active owner;
I1/S1 still refuse non-actor inbox/send eligibility under the existing federation rules.
Current owners may GET/DELETE while suspended or banned; only registration/send/manual-redelivery
require active eligibility (parent decision question-146fc797f523469ca5c83ce8daca1f33). The normal JWT
and organization-context middleware is unchanged; no authentication exception is introduced.

## Authority and replay boundary

The authoritative Account lifecycle source is **the complete `account_events` stream**, reconstructed
under its Account gate, **not** the eventually consistent `accounts` projection. This applies to
registration, ownership transfer, unlink and the reusable permission-check port. Suspension expiry
is evaluated against current time. BAN/suspension hold the link (ID/generation unchanged).
Incomplete streams (including seq commit inversion) fail closed for authorization; the projector
warns and preserves its existing window retry rather than falling back to a projection.
If a historical Created event refers to an AuthAccount that no longer exists, projection continues
without recreating its auth linkage or Keto owner relation; unrelated DB/lifecycle errors still roll back.

Current Profile ownership is rechecked on its locked row; normal transfer writes its Profile event,
Profile row and ledger ownership in one transaction. The pre-gate owner is only a candidate.
A changed candidate retries from discovery in a **new transaction** (at most three attempts);
persistent concurrency returns 409. Never acquire a new, possibly lower Account gate while
retaining the old one.
The Account projector settles the whole Profile set of a lifecycle replay up front (live Profiles,
ledger-only IDs and every Profile stream a reactivation may restore) and takes those Profile gates
ascending, then the relationship gates ascending, before deactivating or restoring anything.
An organization requires the existing organization context; a personal auth linkage alone does
not grant organization-context access.

`profile_links` has no FK to the disposable Account/Profile projections. The immutable Profile ID,
actor snapshot and link ID remain after Profile deletion. Partial unique indexes enforce one
active link per (Profile, client) and one active collection holder per Profile (see
"Link consent" below). A link is created by a consent (generation 1); unlink increments once, repeated unlink
never increments. Re-registration/origin change uses a new ID. Transfer preserves ID/origin/
generation and updates ownership and the Account-version replay barrier together.

`registered_account_version` is the version of the **current owning Account** observed at
registration/transfer. Deactivation applies only to links whose barrier is older than the
specific event version. The deactivation Account/version is retained on the ledger. Old event
replay therefore cannot revoke a home registered after reactivation or transferred into an
Account after that event. No projector/reactivation code creates or reactivates a link.

## Shared lock order and bounded transactions

All new lifecycle participants follow this order (Q1/S1/I1 must preserve it):

1. Account transaction-scoped advisory gates, distinct IDs ascending.
2. Profile lifecycle advisory gates and existing Profile row locks, IDs ascending.
3. Existing relationship locks, if needed (Profile rows still precede relationship locks).
4. Link rows, link IDs ascending.
5. Global quota/concurrency -> Profile quota -> origin slots (Q1/S1).
6. Jobs/quarantine -> attempts/audits (Q1/S1).

No session locks. Transfer takes both source/destination Account gates **before** the Profile.
Claim-only transactions must not climb from a job lock back to lifecycle gates.

Only gate-bearing transactions set LOCAL lock timeout 2s, statement timeout 3s, idle-in-transaction
limit 5s. The Rust transaction owner enforces a wall-clock 5s budget from transaction creation (activated only on a gate attempt),
including commit; PG16 has no `transaction_timeout`. Timeouts roll back (API retryable 5xx;
projector error/warning and retry). Non-gate transactions keep existing pool/DB defaults and do
not inherit that timer. Account Created/Updated/Warned do not change delivery eligibility and do
not introduce a gate. Eligibility state events do; event-store standalone compatibility writes
are wrapped atomically, while an existing outer transaction is joined.

Three revokers join the same DB-only cancellation participant:

- current-owner unlink;
- Account Deactivated event append (same transaction as link invalidation, all owned Profiles,
  including ledger-only identities; **no physical deletion dependency**);
- Account projector replay/deactivation defense, before Profile row deletion.

The Account projector reads a bounded batch, then commits **one Account per gate-bearing
transaction**, and checkpoints separately. It applies every deactivation event before deciding
the final snapshot, including a deactivate/reactivate pair in one batch. The write-side snapshot
also prevents a truncated window ending on an old deactivation from deleting a newer active
Profile/link. Keto calls happen **after commit**, never under a gate or DB transaction. Profile
restoration locks IDs in order; deactivation deletes every owned Profile, not LIMIT 1.
The existing Profile relationship advisory gate is acquired before link locks, including on
deactivation append, because the subsequent physical deletion may cascade into relationship tables.
A defensive DB trigger refuses an uncoordinated physical Profile deletion with active links.

`LinkCancellationParticipant::cancel_link_generation` is the Q1 transaction participation port:
L1 calls it with the invalidated **previous active generation**, after all relevant link locks,
before commit. Q1 now fences the old generation and releases aggregate logical job/quarantine
capacity on that connection. Physical removal is bounded later (128 bodies/transaction): the
persisted unlinked/released ledger is the durable cleanup predicate, not a post-commit enqueue.
This packet-authorized fallback follows an uncompressed full Account deletion that exceeded the
3s statement bound. See [storage evidence and ports](post-relay-storage.md). No HTTP is awaited.
Failure propagates to roll back the entire revocation transaction.

Q1 provides the send-authorization port (no HTTP worker). S1 uses the same gate/owner/link read, stores its
permit and commit **before** network I/O (plan A). Revocation committed first => no new permit;
a prior successful permit may run only within its original absolute deadline. Unknown commit =>
no send. HTTP must hold **zero** DB connections/transactions/locks. L1 tests use test-owned permit
rows and P0/P1/revoker-precommit pause points; these are not production queue tables.

## Account-owned Profile set invariant

**Invariant:** adding/removing a Profile or changing its owner requires the affected Account
lifecycle gate(s). A same-owner content update is not a set write: it cannot INSERT or SET
`account_id` / `owner_kind`, even when a row is deleted or transferred after planning.

Runtime SQL allowlist (checked by `profile_write_statement_inventory_matches_allowlist`):

| Statement | Driver entry | Required Account gates |
| --- | --- | --- |
| INSERT | `ProfileReadModel::create` → private `insert_profile` (profile.rs) | target |
| INSERT … ON CONFLICT DO UPDATE | `ProfileProjectionWriter::upsert` (projection.rs) | target and the stored source, if any |
| UPDATE that SETs ownership | `ProfileReadModel::update` (profile.rs), transfer acceptance only | stored source and target |
| DELETE WHERE account_id | `HomeLinkStore::delete_owned_profiles` (home_link.rs) | that Account |

INSERT/upsert is one statement category; ownership UPDATE and Account-scoped DELETE are the
other two. There is no Profile `Deleted` event or runtime per-Profile DELETE entry.

`lock_accounts` records each ID **after** PostgreSQL grants its transaction-scoped advisory
lock. Each set-writing entry checks this connection's transaction and recorded IDs **before**
issuing a write (and checks both owners for a move). Missing proof is an immediate error, not a
best-effort convention. A new transaction clears the proof; savepoint rollback restores the
pre-savepoint gate record because PostgreSQL releases locks acquired after that savepoint.
Owner-changing SQL also predicates on the observed source owner, so a raced source cannot be
silently overwritten. The private INSERT is shared with the explicitly named
`create_initial_personal_account_profile` exemption: only the first Profile of a **new**
personal Account, whose ID is generated inside the creation transaction and invisible until
commit. The exemption rejects organisation Accounts. Organisation creation generates RSA
material **before** taking the Account gate, then saves events/Profile/key atomically.

Both Profile projector branches (batch and gated same-owner re-plan) and Profile editing use
`update_content`: `WHERE id=… AND account_id=<expected owner> AND version<=<snapshot>`,
without ownership in SET. Zero rows triggers a re-read: equal/newer same-owner state is skipped;
missing/changed-owner state is deferred to a fresh bounded gated plan. Batch updates lock rows
in **Profile ID ascending** order, independent of event sequence and hash iteration order.
Fresh materialization and owner moves check the **folded current owner**, including the
Account event stream's deactivation, rather than the original Created owner. Unknown/incomplete
Account history is skipped for window retry, never replaced by an active read-model fallback. Account-gated
re-planning repeats this check, so a transferred Profile cannot return after its current owner
withdraws. Account reactivation explicitly restores identity from history, not an old link; before taking
any gate it also discovers stored source owners of lagging transferred rows, then takes all
required Account gates ascending. A raced source causes a fresh transaction, not an extra gate.
Username-only writes (normal setter and cutover recovery) are not set changes. Migrations and
test-mode reset are offline/test-only exceptions; raw SQL bypassing the driver is outside this
runtime enforcement boundary (no DB trigger was added).

**Order guard.** A new Profile gate below one already held, or any new Profile gate after a
relationship gate, fails with `Concurrency`; re-entry into an already held Profile gate is
allowed. Callers roll back and retry in a **new** transaction with the full ordered set. The
Account/Profile projectors retry at most three times per unit and propagate exhaustion without
advancing the checkpoint. External permission calls remain outside gate-bearing transactions.

## Migration and recovery

Migration `20261122000200` is additive and rehearsed on empty and populated pre-L1 schemas.
Older sqlx binaries can reject the extra migration; do not claim downgrade compatibility. Restore
only a disposable DB copy for verification; prefer forward fixes, and never drop the ledger to
make an old binary start. Reconcile links/capacity and remove expired/revoked bodies before any
future relay restart after backup recovery. Physical backup retention/access controls are separate
from logical unlink; unlink does not erase historical backups.

## Emergency stop (not an owner API)

Owner unlink is **not** an operator endpoint. Stop every relay worker/operator delivery process,
or block egress at deployment infrastructure; ask the owner to unlink if possible. Until a
worker-only switch exists, stopping an integrated server may also stop its inbox. Allowlist changes
alone are **not** immediate revocation during rolling deployment. Already-authorized attempts /
bytes delivered cannot be recalled. Continued acceptance while delivery is stopped will fill quota:
monitor it. Relay workers and these operational controls are follow-up S1/B1/T1 work, not enabled
by L1.

## Acceptance evidence

All DB tests run with a real PostgreSQL 16 service; the dedicated Home links lifecycle DB CI
job rejects zero matches or ignored acceptance tests. Test names below omit their module prefix.

| Invariant | Regression test |
| --- | --- |
| Concurrent registration, active maximum one | `concurrent_registration_has_one_active_home` |
| Idempotent unlink; old ID cannot unlink new home | `unlink_is_idempotent_old_id_does_not_unlink_new_home` |
| Deactivation commit, logical deletion, all Profiles, replay barrier | `deactivation_commit_revokes_all_profiles_with_rows_remaining_and_fences_replay` |
| Authority despite projection lag; BAN and suspension expiry | `write_side_ban_is_seen_while_projection_is_active`, `suspension_uses_committed_state_and_expiry_without_unlinking` |
| P0 / revoker-precommit, stalled P1 rollback, local timeout only | `p0_and_unlink_precommit_stop_points_serialize_mock_authorization`, `p1_stalled_permit_rolls_back_and_bounds_revocation_wait`, `lifecycle_timeouts_are_transaction_local_and_plain_transactions_remain_unbounded` |
| Existing relationship gate precedes link locks | `deactivation_waits_for_existing_relationship_gate_before_locking_links` |
| Reactivation replay (mixed linked/unlinked Profiles, rows physically deleted): all Profile gates ascending before relationship gates | `home_link_projector_reactivation_replay_locks_all_profiles_ascending_before_relationships` |
| Profile created after the set was settled: fail fast, release the high gate, retry with the complete set | `home_link_projector_retries_when_profile_set_grows_after_it_was_settled` |
| Organisation Profile creation and Profile-projector materialization queue on the Account gate | `home_link_organization_profile_creation_waits_for_the_account_gate`, `home_link_profile_projector_materialization_waits_for_the_account_gate` |
| Missing historical AuthAccount does not block or restore privileges | `missing_auth_history_does_not_block_projection_or_recreate_an_auth_link` |
| Populated old schema and old-binary migration refusal | `additive_migration_on_populated_main_schema_and_old_binary_refusal` (other fixtures migrate empty schemas) |
| JWT/current owner/allowlist/mode/username-less API | `home_link_api_auth_origin_modes_and_idempotency_including_non_actor_profile` |
| Held owner may inspect/unlink, but not register; no stranger access | `home_link_held_owner_can_inspect_and_unlink_but_cannot_register` |
| Transfer retains identity; prior owner loses operations | `home_link_transfer_preserves_identity_and_old_owner_cannot_list_register_or_unlink` |
| Register / unlink / actual transfer race | `home_link_register_unlink_and_real_transfer_race_keeps_only_current_owner` |
| Same-batch deactivation/reactivation; stale replay leaves new home | `home_link_projector_same_batch_deactivate_reactivate_and_stale_replay_keep_new_link` |
| FK-safe physical deletion, ledger retained, reactivation no revival | `home_link_projector_physical_delete_retains_ledger_and_reactivation_does_not_revive` |
| All three revokers serialize with P1 | `home_link_all_three_revokers_serialize_with_a_precommit_permit` |
| One Account owns multiple Profiles: projector revokes/deletes all | `home_link_projector_revokes_and_deletes_every_profile_of_an_organization` |
| Slow external Keto does not hold the gate / wait for HTTP | `home_link_account_event_commit_and_projector_do_not_wait_for_http` |
| Strict origin syntax; DNS mixed/private/rebinding; policy revalidation | `origin_normalization_and_rejection`, `home_origin_revalidates_allowlist_and_every_dns_answer_for_each_operation` |

The full S1 P2/P3/P4 send/deadline/stale-result and operator-redelivery matrix remains S1/T1
work: no production send permit, relay job, or operator-redelivery implementation exists in L1.

## Link consent (U1 `link-consent-server`)

`POST /api/v1/profiles/{id}/links` and `trust_mode` are gone. A link is created or re-used only by
the consent flow (`GET /oauth2/consent` for a request whose scope contains `emumet:*`, then
`POST /oauth2/consent/link`); the contract and examples E1-E10 are in the host repository
(`intents/emumet/contracts/link-consent-api/`); a byte-for-byte copy with its base commit lives in
`docs/contracts/link-consent-api/` (see `SOURCE.md` there) and is what the tests read.

- **Commit point.** One DB transaction (migration `20261215000001`) is the point of no return:
  link create/re-use, snapshot (`connect_url`, `client_name`, `client_official`,
  `private_requested`), `grant_id` switch, collection move, private setting, audit row, attempt and
  submission record. Hydra `accept` is sent only afterwards, from the stored content, and the
  accepted `redirect_to` is stored once. Only Hydra 401 is `410 consent_restart_required`;
  outages and unknown answers are 5xx and are retried from the stored content. A pre-commit
  rejection (`collection_moved`, `selection_stale`, `not_permitted`, `profile_unavailable`) is
  recorded per submission and sends nothing to Hydra.
- **Session.** The BFF forwards the user's `Cookie: ory_kratos_session=...`; Emumet verifies it
  with Kratos `whoami` and compares the identity id with the Hydra subject. A missing or invalid
  session, or another subject, is `403 not_permitted` and discloses nothing.
- **Re-consent** switches only the link's `grant_id`; old access tokens stop verifying at the
  signing API (that check is part of the signing API, not of this unit). Hydra's (subject, client)
  revocation is never called.
- **Private (DM / followers-only) posts.** `profile_links.perm_receive_private` is the source of
  truth; the token scope is never changed by it. `post_relay_bodies.audience_private` classifies
  each body: public (`false`) only when the ACTIVITY ITSELF has a Public address in its own `to`/`cc`
  (an embedded object's addressing and a missing addressing never make it public), private
  (`true`) for any other readable body, `NULL` (unclassified, treated as private) when it cannot
  be read (unparseable, no `raw_body`). The Rust `classify_audience` and the migration's SQL
  classifier are the same rule. Admission, send authorization,
  automatic retry and manual redelivery all require `audience_private = false` or the link's
  `perm_receive_private`, whether or not the link holds the collection. Turning the setting off
  (`LinkPrivateSetting::set_receive_private`, shared with the future management API) cancels the
  link's unsent private/unclassified bodies in the same transaction. Migrated `trust_mode = 3`
  rows keep sign/receive/collection and start with the private setting off.
- **Shared foundations for the management API (U5).** `LinkPrivateSetting`, the organization role
  helper (`OrganizationRole`, membership locked `FOR SHARE` until commit), the `link_audits`
  table (`link_consented`, `link_unlinked`, `link_private_changed`), `unlink_reason` values
  (`owner`, `account_deactivated`, `operator`; nothing here writes `operator`) and
  `server/src/problem.rs` (problem+json with `code`).

### Continuing a consent with another account (U7A `link-consent-switch-account-server`, D121)

The consent screen's "log in with another account" lets another account continue the client's
authorization request. The contract (tables R-T / R-X, G2, 5', derivation, orders) and example E11 are
in the same host contract and in the copy under `docs/contracts/link-consent-api/`; this section is
only the server's side of it.

- **State** (migration `20261219000001`, four columns on `link_consent_challenges`): the digest and the
  expiry (30 minutes, database clock) of the one-time ticket, `switch_ticket_used_at` and
  `switch_subject` (the subject the ticket was issued for). A challenge is "issued" (ticket, not
  redeemed), "redeemed" (terminal: nothing goes on) or "committed" (an attempt exists; terminal);
  redeemed and committed exclude each other. The consent screen's GET (`record_challenge`) never
  touches these columns.
- **One lock.** Issue, re-issue, redemption and the consent commit all take the same
  `pg_try_advisory_xact_lock` of the challenge inside their own transaction and re-read the state
  after taking it (a busy lock is `409 consent_in_progress`; a ticket is never spent by it). Kratos,
  Hydra and the continuation URL are all resolved before the lock; only the database is touched while
  it is held. The redemption is one conditional `UPDATE` (digest, unused, unexpired, client, subject,
  no attempt) and only exactly one row consumes the ticket.
- **R1 and the redeemed state in one snapshot.** `prior_of` reads attempt, submission and the
  challenge's switch state in ONE statement, so a recorded refusal (409 / 403 / 422
  `profile_unavailable`) always answers as recorded; a redeemed challenge answers a not yet recorded
  submission with `Prior::Abandoned` (410 for the subject the ticket was issued for, 403 for anyone
  else). The same function is used before and under the lock; under the lock an abandoned
  challenge writes nothing (no attempt, submission, link, audit or Hydra call).
- **Continuation URL** (`application::service::link_consent::derive_resume_url`): from Hydra's
  `request_url` of the consent request read at redemption time, never from the browser. Origin and
  path must be exactly the provider's public authorization endpoint, which Emumet derives from the
  existing `HYDRA_ISSUER_URL` (`kernel::config::HydraAuthorizeEndpoint`; no new variable, and it
  must agree with the BFF's `HYDRA_PUBLIC_URL`), the `client_id` must be the consent request's, once.
  Every `prompt` is replaced by `prompt=login`. A request that cannot be continued is `422
  switch_unavailable` at issue time (before anything is logged out) and at redemption.
- **Routes.** `POST /oauth2/consent/link/switch/ticket` and `.../switch/redeem`, reached through
  `OAuth2Api` like the other consent routes.
- **Tests.** DB: `driver/src/database/postgres/post_relay/tests/consent.rs` (`dr_1`-`dr_10`, with the
  test-only stop points `switch_issue_locked` and `switch_redeem_locked`); route:
  `server/src/route/oauth2/link_consent_tests.rs` (named by the row of the response table, with
  the ordering cases driven by a delayed Hydra answer). Both are in the filters of the existing
  `Home links lifecycle DB` job. Real Hydra: case 49 of the T1 suite (the `post-relay` e2e job).

### Migration and rehearsal of `20261215000001`

Release procedure for every environment (LC-01; the acceptance for existing rows is a release-time
comparison, decided by the lead for this scope - real-environment numbers are not part of the repository):

1. BEFORE deploying: `psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f docs/link-consent-migration-precheck.sql`
   ([`link-consent-migration-precheck.sql`](link-consent-migration-precheck.sql)). It only SELECTs and creates
   one function in `pg_temp` (so it cannot run in a READ ONLY transaction). The function is the
   migration's own classifier (a test compares the two texts). Keep the output.
2. Deploy (the migration runs).
3. Right AFTER, before new consents or relay traffic: the same with
   [`link-consent-migration-postcheck.sql`](link-consent-migration-postcheck.sql). Keep the output.
4. Pass criteria (every one must hold; otherwise stop and report):
   - precheck `links/other_trust_mode` = 0 and `links/unlink_reason_violations` = 0;
   - `links/total` equal before and after; postcheck `links/migrated_rows_with_the_three_permissions_and_private_off`
     = precheck `links/trust_mode_3`;
   - `bodies/other/*` (public, private, unclassified) equal before and after;
   - `bodies/active_link_current_generation/public` equal before and after;
   - postcheck `bodies/active_link_current_generation/private` = 0 and `.../unclassified` = 0;
   - postcheck `misc/counter_cancelled` - precheck `misc/counter_cancelled` = precheck
     `bodies/active_link_current_generation/private` + `.../unclassified`.

The A1 migration test runs both files against a populated old-schema database and asserts these
criteria (and prints both tables as `[LC-01]` lines).

### Tests against the real Ory stack

`server/tests/e2e_post_relay/link_consent.rs` (cases 40-43 and 49, `bash e2e/post-relay/run.sh`, filter `T1_FILTER=case4`):
real Hydra v2.3.0 stop/restart and consent expiry (`ttl.login_consent_request: 60s` in
`e2e/post-relay/hydra.yml`), accept faults through `hydra_proxy.rs` (failure before Hydra, response lost,
late response beyond the 10 s client timeout), re-consent without a Hydra revocation (old refresh still
exchanges but carries the old `grant_id`), an organization granter change, and the private (c2) gate with
real deliveries. The driver test `a_membership_change_racing_the_commit_is_serialized_either_way` uses
test-only stop points inside the commit (`driver::...::link_consent::stop`, compiled into the driver test
build only).

Case 40 also uses test-mode-only stop points of the accept path (`application/.../link_consent.rs`
`test_stop`, compiled only with the `test-mode` feature; armed by files in the directory named by
`EMUMET_TEST_LINK_CONSENT_STOPS`): after the commit before the accept, after the verifier was stored,
and after an accept failure before the lease is released. With them case 40 kills and restarts the
process (S5k), lets a newer processing win after the lease ran out while the old failure arrives late
(S4b) and holds a Hydra answer in flight while the same submission is sent again (S8).

## Link management (U5 `link-management-server`)

Authentication is the existing JWT; the `X-Organization-Id` header is **not** used. The caller's
personal Accounts are those of the authenticated `auth_accounts` row (`auth_id`), never of other rows
that carry the same `sub` under another issuer. The role is read from the committed membership inside the transaction (the U1 helper: Account gate →
Profile gate → relationship gate → `FOR SHARE` on the active membership), so a demotion,
deactivation or removal racing a PATCH/DELETE is serialized with it: either the operation commits
before the change, or it answers 403 and writes nothing. Errors are `application/problem+json`
with a `code`; retryable failures (lock/statement timeout, serialization) are `503
temporarily_unavailable` with `Retry-After: 1`.

| Request | Who | Answers |
| --- | --- | --- |
| `GET /api/v1/profiles/{id}/links` | personal owner; active members of the organization | 200 `{viewer:{can_manage,org_role,org_name}, collection:null\|{link_id,origin}, items:[...]}`; 403 `not_permitted`; 404 `not_found`; 503 |
| `PATCH .../links/{link_id}` `{"receive_private": bool}` (unknown fields: 400 `invalid_request`) | personal owner; organization Owner/Admin | 200 with the row (same value: 200, nothing written); 403; 404; 409 `link_already_unlinked`; 422 `private_not_requested`; 503 |
| `DELETE .../links/{link_id}` | personal owner; organization Owner/Admin | 204 (this request unlinked it); 403; 404; 409 `link_already_unlinked` (was an idempotent 204 in L1); 503 |

- **Viewer.** `org_name` is the name of the organization Account that owns the Profile (the same value as the `org_name` of the consent API's organization group); it is null for a personal Profile, so it is null exactly when `org_role` is null.
- **Items.** `status` is `active`, `stopped` (`unlink_reason='operator'`, reserved and read only:
  nothing writes it yet) or `unlinked` (`owner`, `account_deactivated`). One function
  (`kernel::link_management::is_listed`) decides which rows are listed; until the object proxy
  exists every row stays. `service_name`/`official`/`connect_url`/`private_requested` are the
  snapshot of the last consent; the list never calls Hydra. `relink_available` is true only for
  an unlinked (not stopped) row, for a viewer who can manage, when the Profile has no active link of
  the same client (by origin when `client_id` is null).
- **Private setting.** `receive_private` is the link's own setting; PATCH changes only it (token,
  `grant_id` and Hydra are untouched, the peer is not told). Turning it on needs `private_requested`
  and `perm_receive`, otherwise 422. Turning it off cancels unsent private and unclassified bodies of
  that link in the same transaction (U1's `LinkPrivateSetting`); turning it on again does not
  restore them. One `link_private_changed` audit per real change.
- **Unlink.** One `link_unlinked` audit, `generation + 1`, unsent bodies cancelled, the row,
  `client_id` and origin stay. The collection is never handed to another link (`collection` is
  `null`, the outbox is empty). A non-active row answers 409 and nothing is written.
- **Hydra revocation (spec 2.5).** Only the unlink that takes the active links of the link's
  `(grant_subject, client_id)` from one to zero decides to revoke. The decision is made in the
  unlink transaction under the **pair lock** (`pg_advisory_xact_lock` of
  `emumet/link-grant-pair/<subject>/<client_id>`), so two concurrent last unlinks of different
  Profiles give exactly one decision. After the commit, outside the business transaction, the use
  case opens a transaction that does nothing but hold the same pair lock, re-checks that the pair has
  no active link (a re-link that committed meanwhile skips the revocation) and calls
  `DELETE /admin/oauth2/auth/sessions/consent?subject=&client=` with the lock held; the lock is
  released after Hydra answers (the client times out after 10 s). A Hydra failure is logged and the
  answer stays 204. Not shown to the UI.
- **Serialization with the consent commit (CB-05).** Hydra v2.3.0 has no revocation of a single
  consent, so the revocation of a pair would also revoke a grant created for the pair while it is in
  flight. The consent commit of U1 therefore takes the same pair lock (after its gates and the
  stale check, before it creates or renews the link) and waits for it for at most 3.5 s (polling
  `pg_try_advisory_xact_lock`; below the 5 s budget the transaction manager starts at the first gate,
  so the wait ends as `Timeout`, never as that budget's `Internal`). So a consent commit for the pair
  lands either before the re-check (the revocation is skipped) or after the Hydra call (its grant is
  newer than the revocation); never inside it. A commit that cannot get the lock in time fails with
  `KernelError::Timeout`, is rolled back (nothing recorded) and is answered with the existing
  retryable `503 temporarily_unavailable`; the unlink's own wait is bounded the same way (503). The
  revocation side that cannot get the lock in time skips the revocation (best effort, logged).
  A revocation whose Hydra call takes longer than that wait therefore makes a concurrent
  consent commit (or last unlink) of the pair fail with the retryable 503 rather than wait for it.
  The revocation transaction itself holds no gate, so it is not under the 5 s budget (its Hydra call
  times out after 10 s). Remaining limit: a Hydra request that is still being processed after the
  client gave up (10 s) is outside the lock.

### Tests (U5)

`driver ... post_relay::tests::link_management` (`lm02`–`lm09`: permission table with write counts,
role races through test-only stop points, unlink once and concurrently, private setting with the
real relay, revocation decision, pair-lock serialization with the consent commit and its bound, the issuer boundary of the role lookup, status and `relink_available` table) and `server ...
home_link_management*` (HTTP matrix, revocation call counts, ordered "unlink commit → re-link →
revocation processing" and its reverse, Hydra failure, 503 mapping) run in the Home links
lifecycle DB job. The stop points are `cfg(test)` (driver) and `cfg(any(test, feature =
"test-mode"))` (`application::service::link_management::test_hooks`); production builds contain
none. `server/tests/e2e_post_relay/link_consent.rs` cases 44–48 run, against the real Hydra, the last-unlink revocation, the later grant, a consent held
back by a revocation in flight, the order "unlink commit, real consent, revocation resumed" (test-mode stop point
`mgmt_before_revoke_check`) and the real deliveries after the private setting changes (`bash e2e/post-relay/run.sh`, `T1_FILTER=case4`).
