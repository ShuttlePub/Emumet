-- An identity whose authentication settings must not change until `frozen_until`. Emumet only reads
-- it here; the unit that freezes an identity writes it. See docs/auth-settings.md.
CREATE TABLE auth_security_freezes (
    identity_id TEXT PRIMARY KEY,
    frozen_until TIMESTAMPTZ NOT NULL
);
