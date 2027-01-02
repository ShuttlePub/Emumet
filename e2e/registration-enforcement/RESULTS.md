# Registration enforcement on real Kratos: results

Local run of 2026-12-28 (Kratos v1.3.1 at the pinned digest, PostgreSQL 16, Docker). CI runs the same
suite on pull requests that change its paths (scripts/ci/paths.toml), on every push to main and
nightly; its `result.log` is the evidence for a given commit.

| Test (`registration_guard::kratos_e2e::`) | Result |
| --- | --- |
| `real_kratos_code_flow_limits` | 1 passed |
| `real_kratos_courier_redelivery` | 1 passed |
| `real_kratos_d15_q01_through_q11` | 1 passed |
| `real_kratos_q08_smtp_failure` | 1 passed |

## Measured values

| Value | Observed | Condition asserted by the test |
| --- | --- | --- |
| V2: deliveries until the courier abandons a message | 18 | the message ends abandoned; nothing stored, permit unused |
| V6: one canary cycle over four targets, API and browser | 780-871 ms | within 20 s |
| P3: older permit's code arriving after the newer one | `unconfirmed` | both rows keep their own expiry; the order itself is not asserted |

## Behaviour confirmed by the tests

- `real_kratos_code_flow_limits` (V4, V5): after four wrong codes the right one succeeds; after five
  the flow refuses with "too many attempts" (message 4000001) and the count stays 5. A resend keeps
  the count of the flow; a new flow starts at zero. A one-minute flow is not extended by sending
  (submission after expiry: 410 `self_service_flow_expired`).
- Status table rows 2 and 7 changed from the password era: with the Email protection not operational
  the code is still delivered and the registration succeeds, because Kratos confirms the address.
- E3-0: registration by code works with the `profile` method disabled; the registration form's node
  groups are `default` and `profile`; an identity created through the admin API without credentials
  logs in with a code; passkey registration and login work with a software authenticator.
- Refusals: recovery and verification flows cannot be created (400), `method=password` is 404, a
  wrong code is message 4040003 (registration) or 4010008 (login), changing the address after the
  code was sent is 4000036, an unknown address at login is 4000035.
