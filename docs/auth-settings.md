# Authentication settings (E6a)

How a signed-in user changes the credentials of their Kratos identity, as far as Emumet is involved.
This is the source of truth for the contracts the BFF (F2b, F1-S, F3a) and the Kratos configuration
implement against. It covers passkeys, the authenticator app (TOTP), the recovery codes
(`lookup_secret`) and the removal of the second step; the judgement it relies on is
`docs/auth-assurance.md`.

The code lives in `application/src/service/auth_settings.rs`, `kernel/src/auth_settings.rs`,
`server/src/route/auth_settings.rs` and `server/src/auth_mail/settings_hook.rs`.

"2-step verification" and "recently verified" are the product's own rules. They are not NIST
SP 800-63B assurance levels; in particular an e-mail code plus TOTP is not NIST AAL2.

## Terms

| Term | Definition |
| --- | --- |
| window | 900 seconds (`AUTH_REAUTH_WINDOW_SECS` can only shorten it for test stacks). |
| recently verified | `now < verified_until` of the assurance evaluation: one window after `authenticated_at`. Which histories verify is in `docs/auth-assurance.md`. |
| second step | TOTP or recovery codes. Used up codes count; a passkey does not. |
| first registration | Within `now < authenticated_at` + window: for an admin, without any credential (no passkey, no second step); for anyone else, without a second step. The window runs from the last authentication of the session, not from its login. |
| frozen | `auth_security_freezes.frozen_until > now` for the identity. Emumet only reads this table here. |

## Who may change what

The rules are pure functions of `application/src/service/auth_settings.rs`; `authorize` and the hook
before persisting apply the same ones.

| Change | Also needs | Allowed | Otherwise (403) |
| --- | --- | --- | --- |
| Add a passkey (`passkey_add`) | — | recently verified, or the first registration of an admin | `relogin_required` for an admin without any credential, else `reauth_required` |
| Remove a passkey (`passkey_remove`) | Kratos has the credential | recently verified. This includes the last passkey of an admin, after which the admin screens ask to set up again (`admin_entry` is `setup`). | `reauth_required` |
| Set up TOTP (`totp_add`) | no TOTP | recently verified, or a first registration | as for `passkey_add` |
| Make or confirm recovery codes (`recovery_codes`) | TOTP or recovery codes | recently verified, or: the session registered the TOTP and there are no codes yet | `reauth_required` |
| Remove the second step | not an admin; TOTP or recovery codes | recently verified | `reauth_required` |

An authenticator app is never changed in place: the hook refuses to unlink it. An admin cannot
remove the second step.

### What is checked where

| Change | `authorize` | Hook before persisting |
| --- | --- | --- |
| Passkey added or removed | yes | yes |
| TOTP linked | yes | yes |
| TOTP unlinked | no such operation | always `other` |
| Recovery codes made (`regenerate`) | yes | not called by Kratos |
| Recovery codes confirmed, or disabled | confirm: yes; disable: no such operation | yes |
| Second step removed | the delete route | Kratos is not involved |

Kratos asks the hook for a passkey addition **and removal** in the same words, so both are judged by
the rule for adding; a removal has no first registration, as the identity still has the passkey.
Confirming and disabling recovery codes look the same too: both are judged by the rule for confirming.
A disable arrives while the codes exist, so only a recent verification allows it.

| Subject and session | Hook |
| --- | --- |
| Allowed by the table above | 204; a first registration of a passkey or a TOTP is recorded |
| Not recently verified and no other rule allows it | `reauth` |
| Unlinking TOTP, frozen, no session cookie, unknown session, another identity, anything that cannot be read or judged | `other` |

## `POST /api/v1/auth/settings/authorize`

`Authorization: Bearer <access token>` and the browser's `Cookie: ory_kratos_session=…`.

```json
{ "op": "passkey_add" }
{ "op": "passkey_add", "passkey": { "credential_id": "<rawId>", "name": "Phone" } }
{ "op": "passkey_remove", "passkey_remove": { "credential_id": "<base64url>" } }
{ "op": "totp_add" }
{ "op": "recovery_codes" }
```

The first `passkey_add` form is asked before the settings flow and its options are created and writes
nothing. The second is asked with the credential the browser made, before it is submitted to Kratos,
and stores its name. `passkey_remove` is asked before a removal is submitted; allowing it removes
every first registration record of the identity, of all its sessions. They are not restored if Kratos
then fails to remove the passkey. `totp_add` is asked before the authenticator app is shown and again
before its code is submitted; `recovery_codes` before codes are made and before they are confirmed.
All answer `200 {}`.

Errors are `application/problem+json` with `code`, checked in this order:

| Status | `code` | When |
| --- | --- | --- |
| 422 | `invalid_op` | The body does not have one of the shapes above, or the `credential_id` of a removal is not base64url of 1 to 1023 bytes. |
| 403 | `subject_mismatch`, `identity_session_missing` | The session cannot be attributed to the caller. |
| 503 | `assurance_unavailable` | The session, Kratos admin, Keto, the database, the freeze or the first registration records cannot be read or judged. |
| 409 | `frozen` | The identity is frozen. |
| 409 | `state_changed` | A removal of a passkey the identity does not have; `totp_add` with a TOTP; `recovery_codes` without a second step. |
| 403 | `relogin_required` | `passkey_add` or `totp_add` of an admin without a credential, neither verified nor within the first registration. |
| 403 | `reauth_required` | Not allowed by the rules otherwise. |
| 422 | `invalid_name` | See the name rule. |
| 422 | `invalid_op` | `passkey.credential_id` is not base64url of 1 to 1023 bytes. |
| 409 | `credential_exists` | The identity already has this credential. Its stored name is not changed. |
| 503 | `assurance_unavailable` | The passkeys cannot be read, the name cannot be stored or the records cannot be removed. |

## `POST /api/v1/auth/settings/second-step/delete`

Same authentication; no body. It removes the recovery codes and the authenticator app and answers
`204`.

| Status | `code` | When |
| --- | --- | --- |
| 403 | `subject_mismatch`, `identity_session_missing` | The session cannot be attributed to the caller. |
| 503 | `assurance_unavailable` | Nothing can be judged, or a removal failed. |
| 409 | `frozen` | The identity is frozen. |
| 409 | `admin_second_step_required` | The caller is an admin. |
| 409 | `state_changed` | There is no second step. |
| 403 | `reauth_required` | Not recently verified. |

Once allowed, every first registration record of the identity is removed, and then the credentials
through the Kratos admin API (`DELETE /admin/identities/{id}/credentials/{type}`), synchronously:
`lookup_secret` first, then `totp`. Kratos answers 404 both for a credential that is not set up and
for an unknown identity. Only the 404 whose `error.reason` is
`You tried to remove a <type> but this user have no <type> set up.` counts as done; anything else is
a 503. The same request removes what is left. The reason text is that of Kratos v1.3.1 and has to be
checked when Kratos is upgraded.

## `GET /api/v1/auth/security`

Same authentication and the same 403 / 503 answers. It only reads, so no recent verification is
needed.

```json
{
  "is_admin": false,
  "passkeys": [
    { "credential_id": "<base64url>", "name": "Phone", "added_at": "2027-01-01T09:00:00Z" }
  ],
  "has_totp": true,
  "totp_registered_at": "2027-01-01T09:05:00Z",
  "recovery_codes_left": null
}
```

`passkeys` holds the passkeys Kratos has now, oldest first, the ones without a date last, ties by
`credential_id`. `name` is the stored name, else the `display_name` of Kratos, else `"passkey"`.
`has_totp` and `recovery_codes_left` are what the assurance evaluation read. `totp_registered_at` is
`credentials.totp.created_at` of the Kratos admin API, asked without `include_credential=totp` so
that the secret is never read; it is `null` without TOTP.

## Passkey names

Kratos has no field for a name, so Emumet keeps them in `passkey_names`
(`identity_id`, `credential_id`, `name`, `created_at`) and never sends them to Kratos.

- `credential_id` is the WebAuthn credential id as unpadded base64url, the form of `rawId`. The
  Kratos admin API gives it as padded standard base64; Emumet converts it.
- A name has 1 to 64 characters (Unicode scalar values) after surrounding white space is removed,
  and no control characters. Names need not be unique.
- A row of a credential Kratos does not have (the submission failed) is overwritten by the next
  authorization of the same id. Rows are never removed; a row without a passkey is not listed.

## First registration records

Someone who has just registered a first passkey or authenticator app has only a mailed code in the
session history, which then no longer verifies (or never did, for an admin). The record lets that
session go on.

`auth_first_registrations` (`identity_id`, `kratos_session_id`, `flow_id`, `method` `passkey` or
`totp`, `as_admin`, `state` `pending` or `registered`, `expires_at`).

1. The hook before persisting allows a first registration and stores it as `pending`, with
   `expires_at` = `authenticated_at` + window and whether the identity was an admin then. The same
   write removes the expired rows of the identity. If it cannot be stored, the change is refused.
   An allowed passkey is recorded only for an admin; a TOTP for anyone without a second step.
2. The hook after persisting marks the pending row of the same identity, session, settings flow and
   method as `registered`. If Kratos does not persist, this hook is not called and the row stays
   `pending`.

A record has two uses, each reading its own rows of the same session, `registered` and unexpired:

| Use | Rows |
| --- | --- |
| Admission to the admin screens (`docs/auth-assurance.md`) | `as_admin`, whatever the method |
| The first recovery codes (`recovery_codes` and the hook for them) | `method` `totp` |

It never counts as a verification, so it allows no other change and no operation on keys. A row
written while the identity was not an admin never admits, also if the identity becomes one later.
Removing a passkey or the second step removes all rows of the identity.

## Settings hooks (Kratos → Emumet)

`ory/kratos/kratos.yml` calls `web_hook`s in `selfservice.flows.settings.after`:

| Method | Before persisting | After persisting | Body |
| --- | --- | --- | --- |
| `passkey` | yes | yes | `settings-hook-passkey.jsonnet` |
| `totp` | yes | yes | `settings-hook-totp.jsonnet` |
| `lookup_secret` | yes | no | `settings-hook-lookup-secret.jsonnet` |

| Hook | `response.parse` | When |
| --- | --- | --- |
| `POST http://127.0.0.1:8082/auth-settings/hook` | `true` | Before Kratos persists the change; a refusal stops it. |
| `POST http://127.0.0.1:8082/auth-settings/hook/persisted` | `false` | After Kratos has persisted the change. |

`tools/render_registration_kratos.py` fills in the bearer (`--settings-hook-secret-file`) and, if
Emumet is elsewhere, the address (`--settings-hook-url`; HTTPS unless loopback; the second hook is
that address plus `/persisted`).

The body is an allow list:

```json
{ "method": "passkey | totp | lookup_secret", "identity_id": "<uuid>", "flow_id": "<uuid>", "session_cookie": "<ory_kratos_session value or null>" }
```

Both routes are on the internal listener of the authentication mail (`docs/auth-mail.md`), never on
the public router.

| Variable | Default | Rule |
| --- | --- | --- |
| `AUTH_SETTINGS_HOOK_SECRET` / `_FILE` | none | At most one of the two. At least 32 visible ASCII bytes, different from the courier, permit and registration hook secrets. Without it there are no routes (404). An invalid value stops the whole internal listener. |
| `AUTH_SETTINGS_HOOK_ALLOWED_PEERS` | `127.0.0.1,::1` | Peers allowed on the routes (Kratos). |

Without the routes or the listener Kratos cannot persist a change of a passkey, TOTP or recovery
codes.

The hook before persisting judges the session of `session_cookie` for `identity_id`. An admin is
recognised by the auth host of `HYDRA_ISSUER_URL` and the auth account of that identity (neither is
created; an identity without them is not an admin) and the Keto `instance_administrate` check.

| Answer | Meaning |
| --- | --- |
| `204` | Persist the change. |
| `403` with message `4000101` | `reauth`: not recently verified and no other rule allows it. |
| `403` with message `4000199` | `other`: unlinking TOTP, frozen, no cookie, unknown session, another identity, unreadable body, anything that cannot be judged or stored, or no answer within 5 seconds. |
| `401` / `403` without a body | Wrong bearer / peer. |

The 403 bodies have the shape Kratos turns into flow messages
(`{"messages":[{"instance_ptr":"#/","messages":[{"id","text","type":"error"}]}]}`), so the settings
submission answers 4xx with that message id and nothing is persisted.

The hook after persisting answers `401` / `403` for a wrong bearer or peer and `204` in every other
case: Kratos has already persisted the credential and would fail the submission on an error. A
failure is only logged; the row stays `pending` and the user verifies in the usual way.

Confirming recovery codes leaves the Kratos session at `aal2` with a `lookup_secret` record after
`authenticated_at`, which stays. The assurance evaluation does not count that record.

## Order of adding a passkey (BFF)

1. The user confirms or changes the suggested device name.
2. `authorize` `{ "op": "passkey_add" }`; only after 200 is the settings flow created and its
   options returned.
3. On submission the BFF first checks user presence, user verification and its own procedure cookie.
4. `authorize` with `credential_id` = `rawId` and the name; only after 200 is
   `passkey_settings_register` submitted to Kratos.

A refusal of either `authorize` or of Kratos ends the attempt. `passkey_remove` is submitted to
Kratos only after `authorize` allowed it.

## Limits

- The name row and the credential in Kratos are not written atomically. A failed submission leaves a
  row behind.
- Two submissions of a first registration that both pass the hook before either is persisted both
  get a record.
- A caller of the Kratos admin API, or a deployment that exposes the Kratos public API past the BFF
  without these hooks, is not covered. Of the submissions that bypass the BFF, making
  (`lookup_secret_regenerate`) and revealing recovery codes call no hook (revealing shows the current
  codes); creating recovery codes alone and disabling them pass the hook when recently verified.
- The removal of the second step is not atomic: after a 503 part of it may be gone until the request
  is repeated. Records removed for a change that Kratos then fails are not restored.
