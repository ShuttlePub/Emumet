# Authentication settings (E6a)

How a signed-in user changes the credentials of their Kratos identity, as far as Emumet is involved.
This is the source of truth for the contracts the BFF (F2b) and the Kratos configuration implement
against. The first part covers adding a passkey; the judgement it relies on is
`docs/auth-assurance.md`.

The code lives in `application/src/service/auth_settings.rs`, `kernel/src/auth_settings.rs`,
`server/src/route/auth_settings.rs` and `server/src/auth_mail/settings_hook.rs`.

"2-step verification" and "recently verified" are the product's own rules. They are not NIST
SP 800-63B assurance levels; in particular an e-mail code plus TOTP is not NIST AAL2.

## Who may change passkeys

A passkey may be added only while the identity is **recently verified**: `now < verified_until` of
the assurance evaluation (15 minutes after `authenticated_at`; `AUTH_REAUTH_WINDOW_SECS` can only
shorten it for test stacks). Which histories verify is unchanged from `docs/auth-assurance.md`.

| Subject and session | `authorize` | Settings hook |
| --- | --- | --- |
| General user, verified | 200 | allow (204) |
| General user, not verified (window over, or a code alone with a second step configured) | 403 `reauth_required` | `reauth` |
| Admin, verified (passkey, or code plus second step) | 200 | allow |
| Admin, not verified (a code alone, or window over) | 403 `reauth_required` | `reauth` |
| Admin in setup (no credential yet, signed in with a code) | 403 `reauth_required` | `reauth` |
| Token subject differs from the session's identity | 403 `subject_mismatch` | `other` |
| No session cookie, or not exactly one | 403 `identity_session_missing` | `other` |
| Anything cannot be read or judged | 503 | `other` |

The admin setup row holds until the first registration of an admin has its own rule (second part).

Kratos asks the hook for additions **and removals** and the request does not say which one it is,
so both are judged by the same rule. Emumet has no route that submits a removal.

## `POST /api/v1/auth/settings/authorize`

`Authorization: Bearer <access token>` and the browser's `Cookie: ory_kratos_session=…`.

```json
{ "op": "passkey_add" }
{ "op": "passkey_add", "passkey": { "credential_id": "<rawId>", "name": "Phone" } }
```

The first form is asked before the settings flow and its options are created and writes nothing. The
second is asked with the credential the browser made, before it is submitted to Kratos, and stores
its name. Both answer `200 {}`.

Errors are `application/problem+json` with `code`, checked in this order:

| Status | `code` | When |
| --- | --- | --- |
| 422 | `invalid_op` | The body does not have the shape above, or `op` is not `passkey_add`. |
| 403 | `subject_mismatch`, `identity_session_missing` | The session cannot be attributed to the caller. |
| 503 | `assurance_unavailable` | The session, Kratos admin, Keto or the database cannot be read or judged. |
| 403 | `reauth_required` | Not recently verified. |
| 422 | `invalid_name` | See the name rule. |
| 422 | `invalid_op` | `credential_id` is not base64url of 1 to 1023 bytes. |
| 409 | `credential_exists` | The identity already has this credential. Its stored name is not changed. |
| 503 | `assurance_unavailable` | The passkeys cannot be read or the name cannot be stored. |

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

## Settings hook (Kratos → Emumet)

`ory/kratos/kratos.yml` calls one blocking `web_hook` in `selfservice.flows.settings.after.passkey`,
before Kratos persists the change: `POST http://127.0.0.1:8082/auth-settings/hook` with
`response.parse: true`, body `settings-hook-passkey.jsonnet`.
`tools/render_registration_kratos.py` fills in the bearer (`--settings-hook-secret-file`) and, if
Emumet is elsewhere, the address (`--settings-hook-url`; HTTPS unless loopback).

The body is an allow list:

```json
{ "method": "passkey", "identity_id": "<uuid>", "session_cookie": "<ory_kratos_session value or null>" }
```

The route is on the internal listener of the authentication mail (`docs/auth-mail.md`), never on the
public router.

| Variable | Default | Rule |
| --- | --- | --- |
| `AUTH_SETTINGS_HOOK_SECRET` / `_FILE` | none | At most one of the two. At least 32 visible ASCII bytes, different from the courier, permit and registration hook secrets. Without it there is no route (404). An invalid value stops the whole internal listener. |
| `AUTH_SETTINGS_HOOK_ALLOWED_PEERS` | `127.0.0.1,::1` | Peers allowed on the route (Kratos). |

Without the route or the listener Kratos cannot persist a passkey change.

The hook judges the session of `session_cookie` for `identity_id`. An admin is recognised by the
auth host of `HYDRA_ISSUER_URL` and the auth account of that identity (neither is created; an
identity without them is not an admin) and the Keto `instance_administrate` check.

| Answer | Meaning |
| --- | --- |
| `204` | Persist the change. |
| `403` with message `4000101` | `reauth`: not recently verified. |
| `403` with message `4000199` | `other`: no cookie, unknown session, another identity, unreadable body, anything that cannot be judged, or no answer within 5 seconds. |
| `401` / `403` without a body | Wrong bearer / peer. |

The 403 bodies have the shape Kratos turns into flow messages
(`{"messages":[{"instance_ptr":"#/","messages":[{"id","text","type":"error"}]}]}`), so the settings
submission answers 4xx with that message id and nothing is persisted.

## Order of adding a passkey (BFF)

1. The user confirms or changes the suggested device name.
2. `authorize` `{ "op": "passkey_add" }`; only after 200 is the settings flow created and its
   options returned.
3. On submission the BFF first checks user presence, user verification and its own procedure cookie.
4. `authorize` with `credential_id` = `rawId` and the name; only after 200 is
   `passkey_settings_register` submitted to Kratos. `passkey_remove` is never sent.

A refusal of either `authorize` or of Kratos ends the attempt.

## Limits

- The name row and the credential in Kratos are not written atomically. A failed submission leaves a
  row behind.
- A caller of the Kratos admin API, or a deployment that exposes the Kratos public API past the BFF
  without this hook, is not covered.

## Not yet covered (second part)

Removing a passkey and the last-passkey rule, the first registration of an admin, TOTP and recovery
codes, freezing, and the registration date of TOTP in the list.
