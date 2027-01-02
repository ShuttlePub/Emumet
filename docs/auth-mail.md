# Authentication mail (E4 `auth-mailer`)

Delivery of the six-digit code mails (login, re-authentication, registration, e-mail change). This
is the source of truth for the internal contracts that the other units (E3 Kratos courier / hooks,
A BFF, E6b e-mail change, R-F front-end stack) implement against. The design is E4 of flow C; the
code lives in `kernel/src/entity/auth_mail.rs`, `application/src/service/auth_mail.rs`,
`driver/src/database/postgres/auth_mail.rs`, `driver/src/registration_protection/smtp.rs`
(`AuthMailTransport`) and `server/src/auth_mail/`.

## Configuration

| Variable | Default | Rule |
| --- | --- | --- |
| `AUTH_MAIL_COURIER_LISTEN` | `127.0.0.1:8082` | One internal listener for `/courier/messages`, `/auth-mail/permits`, `/auth-mail/registration-sources` and `/auth-mail/registration-notices` (the last two: `docs/auth-assurance.md`), and `/auth-settings/hook` with `/auth-settings/hook/persisted` when their secret is set (`docs/auth-settings.md`). Never part of the public router or `openapi.json`. |
| `AUTH_MAIL_COURIER_SECRET` / `_FILE` | none | Exactly one of the two. At least 32 visible ASCII bytes. |
| `AUTH_MAIL_PERMIT_SECRET` / `_FILE` | none | Same rule. Equal to the courier secret is a configuration error. |
| `AUTH_MAIL_COURIER_ALLOWED_PEERS` | `127.0.0.1,::1` | Peers allowed on `/courier/messages`. |
| `AUTH_MAIL_PERMIT_ALLOWED_PEERS` | `127.0.0.1,::1` | Peers allowed on the `/auth-mail/*` endpoints (the BFF). |
| `AUTH_MAIL_SITE_HOST` | none (required) | `host[:port]` of the screen where the user types the code, as shown in the browser's address bar. It is put into the warning line of every mail. |

SMTP itself is configured with the existing `REGISTRATION_SMTP_*` / `REGISTRATION_EMAIL_FROM`
variables (`docs/registration-protection-readiness.md`).

`AUTH_MAIL_SITE_HOST` is lower-cased and must be DNS labels (`[a-z0-9-]`, not starting or ending
with `-`) joined by `.`, or `localhost`, optionally followed by `:1`–`:65535`, at most 253
characters. A scheme, path, user info, whitespace or non-ASCII (write IDNs as punycode) is invalid.
It is **not** derived from `PUBLIC_BASE_URL` (the ActivityPub origin) or from the request URL.
When it is unset or invalid, or SMTP/From is not usable, the sender is **suspended**: no row is
leased, no attempt is consumed, rows end as `abandoned(expired)` when their code expires, and one
`error` line is logged at start-up (the value is never logged). The listener and the permit
endpoint keep working.

The listener starts only when the secret variables (the four above and the settings hook's two) are
not all unset. A missing or invalid courier or permit secret, an equal pair, or an invalid settings
hook secret stops only the listener (an `error` is logged); the sender and the cleanup run
regardless, so rows queued through `enqueue_auth_code` are still delivered.

## `POST /auth-mail/permits` (BFF → E4)

`Authorization: Bearer <permit secret>` exactly once; body ≤ 8 KiB, unknown fields rejected:
`{"purpose":"login"|"reauth"|"registration","recipient":"<email>"}` (`email_change` is 400: E6b
takes its permit inside its own transaction).

| Response | Meaning |
| --- | --- |
| `200 {"allowed":true,"permit_id":"<32 hex>"}` | Allowed. |
| `200 {"allowed":false}` | Reserved address, or `registration` while the registration gate is not accepting. No permit is created. |
| `200 {"allowed":false,"limit":"interval"\|"hourly","retry_at":"<RFC 3339 UTC>","retry_after_secs":n}` | Limited. `retry_at` is the unrounded release time with the database's fractional seconds (for example `2026-12-24T12:00:00.2Z`); only `retry_after_secs` is rounded up (at least 1). Rounding up to minutes is a display concern of A and M. |
| `400` / `401` / `403` (no body) | Malformed / authentication / peer. |
| `503` (no body) | Not answered within 5 seconds of receipt, or a database error. A permit may or may not exist (if it does it counts toward the limits). Treat as "not allowed". |

Limits (all four purposes together, per recipient): at least 60 seconds between permits (exactly 60
is allowed) and at most 15 permits in the last hour. If both apply, `hourly` wins and the later
release time is returned. The response never reveals whether the address is registered.

## `POST /courier/messages` (Kratos courier → E4)

Bearer = courier secret; body ≤ 8 KiB, unknown fields rejected:
`{"template_type":string,"recipient":string,"code":"^[0-9]{6}$","request_url":string|null,"permit_id":string|null}`
(`permit_id` may be omitted). `request_url` only decides the purpose and is never stored.
`204` means stored, duplicate, suppressed or captured (not distinguished); `400`/`401`/`403`;
`503` means the outcome is unknown (Kratos retries; duplicates are absorbed by the permit).

Arrival order (one transaction, 5 seconds including the body read, pool, lock waits and commit):
b unknown template → `suppressed(unknown_template)`; c reserved address → `captured`; d no
permit id → `suppressed(no_permit_missing)` (+ `warn`); e a row with the same permit id exists →
nothing; f permit unknown / address or purpose mismatch → `suppressed(no_permit_unknown |
no_permit_mismatch)` (consumed permits are checked first); g the code is older than 600 seconds
after the permit → `suppressed(expired)`; h otherwise `pending` and the permit is consumed. Rows
of b, c, d and f never occupy a permit's unique slot.

`registration_code_valid` is `registration`; `login_code_valid` is `reauth` when the query has
exactly one `refresh` parameter equal to `true`, otherwise `login`.

## In-process API

`enqueue_auth_code(executor, recipient, code, ttl)` (for E6b, e-mail change): runs only inside the
caller's transaction (anything else is an `Err` with nothing written). `code` must be six ASCII
digits (leading zeros allowed) and `ttl` must equal `AUTH_MAIL_CODE_TTL` (600 s); otherwise `Err`
and nothing is written. It takes the recipient lock, evaluates the limits and either returns
`Enqueued { code_expires_at }` (`T_p + ttl`, to be stored in the caller's verification state in the
same transaction) or `Limited { limit, retry_at, retry_after_secs }` (nothing written). Callers must
commit right after the call (the recipient lock is held until then), compare against the database
clock (`clock_timestamp()`) and run in `READ COMMITTED`.

`take_captured_code(probe)` (for E3's canary): returns the code of a reserved address once, only
if the database clock, read after the row lock was taken, is before `code_expires_at`.

## Sending

A worker polls every second (4 in flight per process), leases one row at a time with
`FOR UPDATE SKIP LOCKED` for 30 seconds, and never starts a connection at or after
`code_expires_at − 10 s`; this is checked after the row lock, again right before the SMTP
connection is opened (`start_before`, a monotonic deadline), and an expired row ends as
`abandoned(expired)`. Replies: after `DATA` only `354` lets the body go out, and only a `2xx` after
the body is `Accepted`; a 3xx after the body, a timeout or a disconnect after the body is
`Unknown` (retried, possibly duplicating); 4xx and everything before the body is `Temporary`; any
5xx is `Permanent`. Retries after 5, 15, 45, 135 seconds, at most 5 attempts. Every result is
written with `id`, `lease_token` and `status='sending'`; a worker that lost its lease changes
nothing (state and readiness).

Only failures before the recipient is presented (connection, TLS, authentication, `MAIL FROM`) are
recorded into the e-mail readiness (with the adapter's observation time). Success, failures after
the recipient was presented and unknown results are not recorded.

## Notice to a registered address (C-68)

A sign-up with a registered address mails a notice instead of a code
(`POST /auth-mail/registration-notices`, `docs/auth-assurance.md`). Its outbox row has
`kind = 'registration_exists'`, purpose `registration`, no code and the permit's expiry (permit +
600 s); only rows of this kind may be live without a code. Sending, retries, retention and logs are
those of a code mail. Subject `このアドレスは登録済みです`; body `このアドレスはすでに登録されています。`,
the link `ログインはこちら` to `https://<AUTH_MAIL_SITE_HOST>/login` (`http` for `localhost`, no token)
and `新規登録の操作があったため送信 · 心当たりがなければ無視してください`.

## Retention and cleanup

Permits and outbox rows are kept for 24 hours, independently; finished rows hold no recipient or
code. A cleanup runs every 60 seconds in batches of at most 1,000 rows per transaction and repeats
until a batch is not full. Expired `captured` codes are cleared. Neither the sender nor
`take_captured_code` relies on the cleanup to reject an expired code.

The deletion helper for test stacks (Q-R4) is exactly:

```sql
DELETE FROM auth_mail_permits p
WHERE p.recipient_hash = $1 AND p.consumed_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM auth_mail_outbox o WHERE o.permit_id = p.permit_id)
```

with `recipient_hash = hex(sha256('emumet/auth-mail/recipient:' || normalized_email))`
(`encode(sha256(convert_to('emumet/auth-mail/recipient:' || $1, 'UTF8')), 'hex')` in SQL).
Unconsumed permits are kept, so the 60 second interval still counts them.

## Logs

Logged: endpoint, status class, state, reason, purpose, attempts, duration, and one line per failed
send with the outbox id, the classified reason and the SMTP stage. Never logged: recipient, hash,
code, permit id, request URL, secrets, lease token, SMTP reply text, the `AUTH_MAIL_SITE_HOST`
value.

## Test stacks

| Stack | How codes travel |
| --- | --- |
| Registration enforcement (`e2e/registration-enforcement`) | Kratos HTTP courier → a proxy in the test → the in-process listener and worker above → an SMTP double in the test. |
| Post-relay (`e2e/post-relay`) | The base compose keeps the HTTP courier (the frontend stack inherits it). `compose.emumet.yml`, used by Emumet's own run only, switches Kratos to SMTP into mailpit. |
| Development and ActivityPub E2E (`compose.yml`) | Kratos sends over SMTP into mailpit (`http://localhost:8025`); Emumet is not involved. |

The tests read a code through `server/tests/support/mail_code.rs`: the decoded `text/plain` part of
exactly one new mail for the recipient and subject, holding exactly one six-digit number.

## Mail text (C-52)

Subjects: registration `新規登録の確認コード`, re-authentication `本人確認のコード`, login
`ログインコード`, e-mail change `メールアドレス変更の確認コード`. The body is the same for all four,
in text and HTML (`multipart/alternative`, UTF-8), in this order, with no link or image:

| # | Approved mock C-52 (v11 `:873-876`, v12 `:884-887`) | Mail |
| --- | --- | --- |
| 1 | `<div class="mailcode">730155</div>` | the six-digit code |
| 2 | `Emumet (<HOST>) 以外の画面には入力しないでください` | `Emumet (<AUTH_MAIL_SITE_HOST>) 以外の画面には入力しないでください` (HTML-escaped in HTML) |
| 3 | `10 分有効 · 心当たりがなければ無視してください` | the same line |

The sender is `REGISTRATION_EMAIL_FROM` (the mock shows `Emumet <no-reply@HOST>`; set it per
deployment).
