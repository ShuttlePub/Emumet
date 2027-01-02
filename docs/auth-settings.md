# Authentication settings (E6a)

How a signed-in user changes the credentials of their Kratos identity, as far as Emumet is involved.
This is the source of truth for the contracts the BFF (F2b) and the Kratos configuration implement
against. It covers adding and removing a passkey, including the first passkey of an admin; the
judgement it relies on is `docs/auth-assurance.md`.

The code lives in `application/src/service/auth_settings.rs`, `kernel/src/auth_settings.rs`,
`server/src/route/auth_settings.rs` and `server/src/auth_mail/settings_hook.rs`.

"2-step verification" and "recently verified" are the product's own rules. They are not NIST
SP 800-63B assurance levels; in particular an e-mail code plus TOTP is not NIST AAL2.

## Terms

| Term | Definition |
| --- | --- |
| window | 900 seconds (`AUTH_REAUTH_WINDOW_SECS` can only shorten it for test stacks). |
| recently verified | `now < verified_until` of the assurance evaluation: one window after `authenticated_at`. Which histories verify is in `docs/auth-assurance.md`. |
| first registration | An admin without any credential (no passkey, no TOTP, no recovery codes, used up ones count) and `now < authenticated_at` + window. The window runs from the last authentication of the session, not from its login. |
| frozen | `auth_security_freezes.frozen_until > now` for the identity. Emumet only reads this table here. |

## Who may change passkeys

A passkey may be **added** when the identity is recently verified, or as the first registration of an
admin. A passkey may be **removed** only when recently verified; that includes the last passkey of an
admin, after which the admin screens ask to set up again (`admin_entry` is `setup`).

| Subject and session | `passkey_add` | `passkey_remove` | Settings hook |
| --- | --- | --- | --- |
| General user, verified | 200 | 200 | allow (204) |
| General user, not verified (window over, or a code alone with a second step configured) | 403 `reauth_required` | 403 `reauth_required` | `reauth` |
| Admin with a credential, verified (passkey, or code plus second step) | 200 | 200 | allow |
| Admin with a credential, not verified (a code alone, or window over) | 403 `reauth_required` | 403 `reauth_required` | `reauth` |
| Admin, first registration | 200 | — | allow, and record it |
| Admin without a credential, neither | 403 `relogin_required` | — | `reauth` |
| Frozen | 409 `frozen` | 409 `frozen` | `other` |
| Token subject differs from the session's identity | 403 `subject_mismatch` | 403 `subject_mismatch` | `other` |
| No session cookie, or not exactly one | 403 `identity_session_missing` | 403 `identity_session_missing` | `other` |
| Anything cannot be read or judged | 503 | 503 | `other` |

Kratos asks the hook for additions **and removals** and the request does not say which one it is,
so both are judged by the rule for adding. A removal has no first registration: the identity still
has the passkey.

## `POST /api/v1/auth/settings/authorize`

`Authorization: Bearer <access token>` and the browser's `Cookie: ory_kratos_session=…`.

```json
{ "op": "passkey_add" }
{ "op": "passkey_add", "passkey": { "credential_id": "<rawId>", "name": "Phone" } }
{ "op": "passkey_remove", "passkey_remove": { "credential_id": "<base64url>" } }
```

The first form is asked before the settings flow and its options are created and writes nothing. The
second is asked with the credential the browser made, before it is submitted to Kratos, and stores
its name. The third is asked before a removal is submitted; allowing it removes every first
registration record of the identity, of all its sessions. They are not restored if Kratos then fails
to remove the passkey. All answer `200 {}`.

Errors are `application/problem+json` with `code`, checked in this order:

| Status | `code` | When |
| --- | --- | --- |
| 422 | `invalid_op` | The body does not have one of the shapes above, or the `credential_id` of a removal is not base64url of 1 to 1023 bytes. |
| 403 | `subject_mismatch`, `identity_session_missing` | The session cannot be attributed to the caller. |
| 503 | `assurance_unavailable` | The session, Kratos admin, Keto, the database or the freeze cannot be read or judged. |
| 409 | `frozen` | The identity is frozen. |
| 409 | `state_changed` | A removal of a credential the identity does not have. |
| 403 | `relogin_required` | `passkey_add` of an admin without a credential, neither verified nor within the first registration. |
| 403 | `reauth_required` | Not recently verified. |
| 422 | `invalid_name` | See the name rule. |
| 422 | `invalid_op` | `passkey.credential_id` is not base64url of 1 to 1023 bytes. |
| 409 | `credential_exists` | The identity already has this credential. Its stored name is not changed. |
| 503 | `assurance_unavailable` | The passkeys cannot be read, the name cannot be stored or the records cannot be removed. |

## `GET /api/v1/auth/security`

Same authentication and the same 403 / 503 answers. It only reads, so no recent verification is
needed.

```json
{
  "is_admin": false,
  "passkeys": [
    { "credential_id": "<base64url>", "name": "Phone", "added_at": "2027-01-01T09:00:00Z" }
  ],
  "has_totp": false,
  "recovery_codes_left": null
}
```

`passkeys` holds the passkeys Kratos has now, oldest first, the ones without a date last, ties by
`credential_id`. `name` is the stored name, else the `display_name` of Kratos, else `"passkey"`.
`has_totp` and `recovery_codes_left` are what the assurance evaluation read.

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

An admin who has just registered a first passkey has only a mailed code in the session history, so
the admin screens would ask to verify again. The record lets that session in.

`auth_first_registrations` (`identity_id`, `kratos_session_id`, `flow_id`, `method` `passkey` or
`totp`, `as_admin`, `state` `pending` or `registered`, `expires_at`).

1. The hook before persisting allows a first registration and stores it as `pending`, with
   `expires_at` = `authenticated_at` + window. The same write removes the expired rows of the
   identity. If it cannot be stored, the change is refused.
2. The hook after persisting marks the pending row of the same identity, session, settings flow and
   method as `registered`. If Kratos does not persist, this hook is not called and the row stays
   `pending`.

A record is used only to admit to the admin screens: a `registered`, unexpired row of the same
session with `as_admin`, whatever its method. It never counts as a verification, so it allows no
change and no operation on keys. A row written while the identity was not an admin never admits,
also if the identity becomes one later. Only `passkey` rows are written so far.

## Settings hooks (Kratos → Emumet)

`ory/kratos/kratos.yml` calls two `web_hook`s in `selfservice.flows.settings.after.passkey`, both
with body `settings-hook-passkey.jsonnet`:

| Hook | `response.parse` | When |
| --- | --- | --- |
| `POST http://127.0.0.1:8082/auth-settings/hook` | `true` | Before Kratos persists the change; a refusal stops it. |
| `POST http://127.0.0.1:8082/auth-settings/hook/persisted` | `false` | After Kratos has persisted the change. |

`tools/render_registration_kratos.py` fills in the bearer (`--settings-hook-secret-file`) and, if
Emumet is elsewhere, the address (`--settings-hook-url`; HTTPS unless loopback; the second hook is
that address plus `/persisted`).

The body is an allow list:

```json
{ "method": "passkey", "identity_id": "<uuid>", "flow_id": "<uuid>", "session_cookie": "<ory_kratos_session value or null>" }
```

Both routes are on the internal listener of the authentication mail (`docs/auth-mail.md`), never on
the public router.

| Variable | Default | Rule |
| --- | --- | --- |
| `AUTH_SETTINGS_HOOK_SECRET` / `_FILE` | none | At most one of the two. At least 32 visible ASCII bytes, different from the courier, permit and registration hook secrets. Without it there are no routes (404). An invalid value stops the whole internal listener. |
| `AUTH_SETTINGS_HOOK_ALLOWED_PEERS` | `127.0.0.1,::1` | Peers allowed on the routes (Kratos). |

Without the routes or the listener Kratos cannot persist a passkey change.

The hook before persisting judges the session of `session_cookie` for `identity_id`. An admin is
recognised by the auth host of `HYDRA_ISSUER_URL` and the auth account of that identity (neither is
created; an identity without them is not an admin) and the Keto `instance_administrate` check.

| Answer | Meaning |
| --- | --- |
| `204` | Persist the change. |
| `403` with message `4000101` | `reauth`: not recently verified and not a first registration. |
| `403` with message `4000199` | `other`: frozen, no cookie, unknown session, another identity, unreadable body, anything that cannot be judged or stored, or no answer within 5 seconds. |
| `401` / `403` without a body | Wrong bearer / peer. |

The 403 bodies have the shape Kratos turns into flow messages
(`{"messages":[{"instance_ptr":"#/","messages":[{"id","text","type":"error"}]}]}`), so the settings
submission answers 4xx with that message id and nothing is persisted.

The hook after persisting answers `401` / `403` for a wrong bearer or peer and `204` in every other
case: Kratos has already persisted the credential and would fail the submission on an error. A
failure is only logged; the row stays `pending` and the admin verifies in the usual way.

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
  without these hooks, is not covered.

## Not yet covered

Setting up TOTP and recovery codes, removing the second step, their hooks, the writing of freezes
and the registration date of TOTP in the list.
