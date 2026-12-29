-- 登録済みのアドレスへの案内 (E5)。コードを持たない行は、この種別の行だけに許す。

ALTER TABLE auth_mail_outbox
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'code' CHECK (kind IN ('code', 'registration_exists'));

ALTER TABLE auth_mail_outbox DROP CONSTRAINT auth_mail_outbox_live_has_payload;
ALTER TABLE auth_mail_outbox ADD CONSTRAINT auth_mail_outbox_live_has_payload CHECK (
    status NOT IN ('pending', 'sending', 'retry_wait')
    OR (recipient IS NOT NULL AND (code IS NOT NULL OR kind = 'registration_exists'))
);
ALTER TABLE auth_mail_outbox ADD CONSTRAINT auth_mail_outbox_notice_has_no_code CHECK (
    kind = 'code' OR code IS NULL
);
