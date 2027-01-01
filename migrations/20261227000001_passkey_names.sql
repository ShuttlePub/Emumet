-- passkey の名前 (E6a)。Kratos に自由な名前の欄がないため、Emumet だけが持つ。
-- identity_id は Kratos の identity、credential_id は WebAuthn の credential id の base64url (padding なし)。
-- 行は消さない。Kratos にない credential の行は一覧に出ない。契約の正本は docs/auth-settings.md。

CREATE TABLE passkey_names (
    identity_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (identity_id, credential_id)
);
