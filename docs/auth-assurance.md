# Authentication assurance (E5)

Whether a login needs a second step, whether the admin screens may be entered and whether an
identity was verified in the last 15 minutes is judged in one place. The BFF and the screens only
use the result. This is the source of truth for the contracts the BFF (flow C, units F2a, F2b, F1)
implements against. Code: `kernel/src/auth_assurance.rs`,
`application/src/service/auth_assurance.rs`, `driver/src/{kratos,kratos_admin}.rs`,
`server/src/route/auth_assurance.rs`, `server/src/auth_assurance_guard.rs` and, for registration,
`application/src/service/auth_mail/registration.rs` and `server/src/auth_mail/`.

## Configuration

| Variable | Default | Rule |
| --- | --- | --- |
| `KRATOS_PUBLIC_URL` | `http://localhost:4433` | `/sessions/whoami`: the session and its `authentication_methods`. |
| `KRATOS_ADMIN_URL` | `http://localhost:4434/` | Credentials of an identity and the lookup of a registered address. **Required for every login**: without a reachable admin API `GET /oauth2/login` rejects the login. |
| `AUTH_REAUTH_WINDOW_SECS` | `900` | How long an identity counts as recently verified. `1..=900`, only test stacks shorten it; other values are ignored with a warning. |

Each Kratos request has a deadline of 2.5 seconds.

## Evaluation

Inputs: the identity session of the `ory_kratos_session` cookie, the credentials the identity has
now (admin API, not the history), whether the caller is an admin, for an admin whether this
session holds a valid record of a first registration it made as an admin
([auth settings](auth-settings.md)), the record of a TOTP change in progress (no unit writes it:
it reads as absent) and the current time. `aal` and the OAuth2 provider's claims are not used.
Only the evaluation reads `authentication_methods`.

**Chain.** Take the records with `completed_at ≤ authenticated_at` in time order; the latest is
`r_n`.

| `r_n` | Chain |
| --- | --- |
| `code` or `passkey` | `r_n` alone |
| `totp` or `lookup_secret` | Go back to the nearest `code` or `passkey` record `r_k`. A passkey: `{passkey}`. A code and `r_n − r_k ≤ 900 s`: `{code, second step}`. Later than that: the second step alone, which satisfies nothing. |

The session **cannot be judged** when it is inactive, has no record, has no `r_k` for a second
step, has an unknown method, `r_n` is more than 1 second before `authenticated_at`,
`authenticated_at` is more than 60 seconds in the future, or an input cannot be read. This never
counts as satisfied.

| Result | Definition |
| --- | --- |
| `second_step_configured` | A TOTP or recovery codes exist (used-up codes count), or a TOTP change is in progress. |
| `second_step_methods` | `totp` with a TOTP, `lookup_secret` with an unused recovery code. |
| `login_satisfied` | `{passkey}` or `{code, second step}`; also `{code}` when no second step is configured. |
| `strong_satisfied` | `{passkey}` or `{code, second step}`. |
| `second_step_pending` | `r_n` is a code at most 900 s old, a second step is configured and usable. |
| `verified_until` | `authenticated_at` + window, else null. Admins, and others with a second step configured, need `strong_satisfied`; others without one need `{passkey}` or `{code}`. |
| `reauth_methods` | `passkey` with a passkey; `code_second_step` with a usable second step; `code` for a non-admin without a second step. |
| `recovery_codes_left` | Unused recovery codes; null without recovery codes. |
| `admin_entry` (admins only, else null) | In this order. `setup`: neither passkey nor second step, whatever the history or a record says. `enter`: `strong_satisfied` or a valid first-registration record. `reauth`: with a `reauth_methods` entry. `unavailable`: otherwise. A record only admits; it never changes `verified_until`. |

## Routes

Both routes take the identity session from the `Cookie` headers; several `ory_kratos_session`
cookies are refused. Errors are `application/problem+json`.

### `GET /auth/login-assurance` (no access token)

`200 {"next", "second_step_methods", "recovery_codes_left"}`. `next`: `authorize` when
`login_satisfied`, else `second_step` when `second_step_pending`, else `unavailable` when a second
step is configured and none is usable, else `restart`. `401`: no single, known and active session.
`503`: the session cannot be judged or an upstream failed.

### `GET /api/v1/auth/assurance` (access token and identity session)

`200 {"kratos_session_id", "second_step_configured", "second_step_methods", "has_passkey",
"second_step_pending", "verified_until", "reauth_methods", "recovery_codes_left",
"admin_entry"}`; every `admin_entry` value is a `200`. The identity of the
session must be the subject of the token: `403 subject_mismatch`, and `403
identity_session_missing` without a session. `503` as above.

### Admin guard

`require_admin_assurance` with `AdminAssurance::Entry` (403 `second_step_required` unless
`admin_entry` is `enter`) or `AdminAssurance::Fresh` (403 `reauth_required` unless verified now).
Behind the JWT middleware, with the same subject check as above; a non-admin gets 403
`permission_denied`. No existing route carries it: the units that add admin operations mount it.

### `GET /oauth2/login`

No access token is involved (the login comes before the token exchange). A challenge Hydra already
authenticated (`skip`) is accepted as before. Otherwise the login is rejected with
`login_required` without a session or when it cannot be judged, with `second_step_required` when
`login_satisfied` is false, and accepted when it is true. The rejection reaches the client's
redirect URI as `error` with its `state`.

## Registration (internal listener, BFF → E5)

Both endpoints are on the auth mail listener (`docs/auth-mail.md`), take the permit secret and the
permit peers, accept a body of at most 8 KiB without unknown fields and answer within 5 seconds.
`400` / `401` / `403` / `503` have no body; a `503` does not say whether anything was written.

### `POST /auth-mail/registration-sources`

`{"source_hash": "<1..=128 visible ASCII>"}` (an opaque value of the BFF for the request source) →
`200 {"allowed": bool}`. Under a lock of the source, `true` records one pass when the source has
fewer than 20 in the last hour; `false` records nothing. Rows are removed after 2 hours.

### `POST /auth-mail/registration-notices`

Called after a `registration` permit and before Kratos: `{"permit_id", "recipient"}`.

| Response | Meaning |
| --- | --- |
| `200 {"notified": false}` | The address is not registered (exact match of a credentials identifier). Nothing is written; the permit stays usable for the code. |
| `200 {"notified": true}` | Registered: the notice mail is queued and the permit is consumed. Do not call Kratos. |
| `409` | Registered, but the permit is unknown, used, of another purpose or recipient, or 600 seconds or more old. Nothing is written. |
| `503` | The lookup or the database failed. |

The lookup runs before the transaction, without a database lock. The answer to the person who
registers must not differ between a registered and an unregistered address.
