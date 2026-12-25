-- 認証メールの配信 (E4 auth-mailer)。permit (BFF が取る送信許可) と outbox (courier の受け口と
-- enqueue_auth_code が積むメール) の 2 つの表。2 つの表の間に FK も cascade も置かない
-- (保持期間が独立で、どちらを先に消しても他方に影響しない)。
-- 契約の正本は docs/auth-mail.md。

CREATE TABLE auth_mail_permits (
    permit_id TEXT PRIMARY KEY CHECK (permit_id ~ '^[0-9a-f]{32}$'),
    recipient_hash TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'reauth', 'registration', 'email_change')),
    created_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE INDEX auth_mail_permits_recipient_created_idx
    ON auth_mail_permits (recipient_hash, created_at DESC);
CREATE INDEX auth_mail_permits_created_idx ON auth_mail_permits (created_at);

CREATE TABLE auth_mail_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    permit_id TEXT UNIQUE,
    purpose TEXT CHECK (purpose IN ('login', 'reauth', 'registration', 'email_change')),
    status TEXT NOT NULL CHECK (status IN (
        'pending', 'sending', 'retry_wait', 'sent', 'abandoned', 'suppressed', 'captured', 'consumed'
    )),
    reason TEXT,
    recipient TEXT,
    code TEXT,
    recipient_hash TEXT NOT NULL,
    attempts SMALLINT NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    next_attempt_at TIMESTAMPTZ,
    lease_token TEXT,
    lease_until TIMESTAMPTZ,
    code_expires_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    CONSTRAINT auth_mail_outbox_live_has_payload CHECK (
        status NOT IN ('pending', 'sending', 'retry_wait')
        OR (recipient IS NOT NULL AND code IS NOT NULL)
    ),
    CONSTRAINT auth_mail_outbox_finished_has_no_payload CHECK (
        status NOT IN ('sent', 'abandoned', 'suppressed', 'consumed')
        OR (recipient IS NULL AND code IS NULL)
    ),
    CONSTRAINT auth_mail_outbox_captured_has_no_recipient CHECK (
        status <> 'captured' OR recipient IS NULL
    ),
    CONSTRAINT auth_mail_outbox_lease_only_when_sending CHECK (
        (status = 'sending' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (status <> 'sending' AND lease_token IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT auth_mail_outbox_reason_matches_status CHECK (
        (status = 'suppressed' AND reason IN (
            'unknown_template', 'no_permit_missing', 'no_permit_unknown', 'no_permit_mismatch', 'expired'
        ))
        OR (status = 'abandoned' AND reason IN ('expired', 'attempts', 'permanent'))
        OR (status NOT IN ('suppressed', 'abandoned') AND reason IS NULL)
    )
);

CREATE INDEX auth_mail_outbox_due_idx ON auth_mail_outbox (next_attempt_at)
    WHERE status IN ('pending', 'retry_wait', 'sending');
CREATE INDEX auth_mail_outbox_received_idx ON auth_mail_outbox (received_at);
CREATE INDEX auth_mail_outbox_captured_expiry_idx ON auth_mail_outbox (code_expires_at)
    WHERE status = 'captured' AND code IS NOT NULL;
-- 予約アドレス (canary) は 1 つの宛先にコードを 1 つだけ送る (L-1)。
CREATE UNIQUE INDEX auth_mail_outbox_captured_recipient_uidx ON auth_mail_outbox (recipient_hash)
    WHERE status IN ('captured', 'consumed');
