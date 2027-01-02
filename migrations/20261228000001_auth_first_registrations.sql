-- First registration of a second step (E6a). The settings hook writes a pending row when it allows
-- a change only because it is the first one, and the hook Kratos calls after it has persisted the
-- credential turns exactly that row into a registered one. A row counts until `expires_at`, the end
-- of the verification window of the session that made it. See docs/auth-settings.md.
CREATE TABLE auth_first_registrations (
    identity_id TEXT NOT NULL,
    kratos_session_id TEXT NOT NULL,
    flow_id TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('passkey', 'totp')),
    as_admin BOOLEAN NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'registered')),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (identity_id, kratos_session_id, flow_id)
);
