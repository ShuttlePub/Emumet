# Real Kratos registration enforcement (D15)

Linux + Docker Compose v2 (rootful CI), or Podman host networking locally. Dedicated ports, all loopback: DB 15448, Kratos public/admin 19433/19434, Emumet public 19480, registration hook 19481, courier proxy 19482, authentication mail listener 19483. Never point this fixture at shared state. Database and container volumes are tmpfs; no named or anonymous volumes. The test uses synthetic credentials/addresses only.

Run `bash e2e/registration-enforcement/run.sh`. It starts PostgreSQL, migrates Kratos v1.3.1 and runs the suite `registration-enforcement` of `e2e/expected-tests.json` through `e2e/suite_runner.py`: every listed test alone, once, each required to report **1 passed / 0 failed / 0 ignored**. The `kratos` and `kratos-courier` services are started, replaced and stopped by the tests only. Success is the last line `scope=full ... failed=0 not_run=0 unexpected=0`; `--only` / `--match` runs print `scope=partial` and are no evidence for the suite.

| Test | What it covers |
| --- | --- |
| `real_kratos_d15_q01_through_q11` | The gate decisions below, the registration hook boundaries, the negative canary and the notifications. |
| `real_kratos_code_flow_limits` | Five code attempts per flow, resend and new flow, flows that expire. |
| `real_kratos_courier_redelivery` | Cut and refused courier deliveries, one outbox row and one mail per permit. |
| `real_kratos_q08_smtp_failure` | SMTP failures of the sender and passkey login while SMTP is off. |

Observed values and results: [RESULTS.md](RESULTS.md).

Both Kratos migrate/serve images are pinned to the same verified v1.3.1 OCI digest `sha256:c47903ba278bbcb330b5af4ce43d33dc17adacc1d40456b8e2a235add8ababa5` (E15b recorded manifest + locally pulled RepoDigest; exercised on Linux/amd64). The container engine verifies image content against that digest on pull; the renderer tests reject tag-only or divergent references.

The suite starts actual Emumet production root/hook routers and the authentication mail listener and worker on TCP, with SMTP and Siteverify protocol doubles and an E15w Webhook receiver. Registration success/denial must agree with both Kratos admin API and identity SQL rows. The production config renderer and hook bodies are reused; only fixture addresses, a fixed Kratos secret and the test-only variants (short flows, unverified schema, removed guard) differ. Emumet restart reconstructs running routers against the same persisted database.

Each checkpoint printed below is a scenario in the single ordered test `real_kratos_d15_q01_through_q11` (not a separate Rust test count):

| Decision | Checkpoint / actual registration assertions |
| --- | --- |
| q01 | `q01_either_email_or_bot_and_both_effective`: both effective, mixed-case address, missing Bot token, browser form without the token, public send without a permit suppressed (registration by the mailed code) |
| q02 | `q02_config_loss_stops`: configurations disabled, registration denied, reopen rejected |
| q03 | `q03_manual_reopen_and_old_flow_closure`: restored configuration stays latched; explicit reopen; pre-existing flow denied after closure; recovery never removes manual closure |
| q04 | `q04_no_public_invitation_bypass_no_invitation_feature`: no invitation feature added; public registration has no claimed invitation/override exemption. Targeted invitation workflow remains outside this unit |
| q05 | `q05_api_verified_readiness`: configuration without business verification cannot open the gate or take a permit; neither configuration nor the periodic worker makes a protection ready; the administrator's **input-less** verification precedes the first registration; the retired token/code inputs are 400 |
| q06 | `q06_temporary_outage_auto_resume`: both providers temporarily fail, registration denied; response evidence restores acceptance without an admin reopen |
| q07 | `q07_single_provider_outage_continues`: with one provider down the other one is enforced. With the Email protection not operational the code is still delivered and the registration succeeds (the address is confirmed by Kratos) |
| q08 | `q08_login_and_authenticated_account_additions`: code login and two Account creates under temporary rejection, configuration loss, restored-but-latched and manual closure, with no hook call. `real_kratos_q08_smtp_failure`: SMTP failures of the sender, and passkey login while SMTP is off |
| q09 | `q09_warning_ack_required`: missing acknowledgement is 400, explicit unprotected override succeeds |
| q10 | `q10_override_persists_until_revoked_and_enforces_ready_protection`: restart/recovery preserves metadata; ready protection still required; explicit revoke |
| q11 | `q11_persistent_notifications_unread_and_e15w_webhook`: outage/recovery/degradation/config-loss/enforcement-loss+restoration/override events in DB-backed unread list and external E15w delivery |

Also: provider timeout bounded fail-closed; `enforcement_hook_removed_negative_canary_restart_manual_reack` creates and cleans reserved identities, persists stop independently of override/provider readiness, survives Emumet restart, requires renewed warning to resume unprotected. Hook receipt matching prevents native-validation failure from masquerading as attestation.

Rejected email addresses are retained across every scenario. After provider timeout and again at suite completion, the test first waits for the counted hook requests to finish, then repeatedly checks **both admin API and identity SQL** for every rejected address for at least **10 seconds** (two five-second hook deadlines, also longer than the six-second synthetic Siteverify stall). This is bounded late-persist observation, not a claim about arbitrarily delayed database work. The q08 regressions assert successful code login + two Account additions in **both manual-closed and provider-outage states**, with **hook call increment exactly zero** around each set of operations.

Logs: `result.log` and CI artifact `registration-enforcement-real-kratos`. The script deliberately does not tear down implicitly. Cleanup separately:

`docker compose -p emumet-registration-enforcement-e15d -f e2e/registration-enforcement/compose.yml down`

Use the same engine as startup; no `-v`. Docker rootless host networking may not be the actual host namespace; use Podman locally or the documented rootful CI. See [operational limitations](../../docs/registration-enforcement.md): finite LB sampling is not replica admission or physical shutdown.
