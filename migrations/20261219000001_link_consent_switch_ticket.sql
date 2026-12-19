-- Link consent: continue a consent with another account (D121, host contract `link-consent-api`).
--
-- A one-time switch ticket is issued for a consent challenge by the subject the challenge belongs to
-- (`switch_subject`) and redeemed once by a different, valid session. A redeemed challenge is a
-- terminal state (`switch_ticket_used_at`), exclusive with a committed one. Only the ticket's digest
-- is stored. `record_challenge` (the consent GET) never touches these four columns.
ALTER TABLE link_consent_challenges
    ADD COLUMN switch_ticket_digest text CHECK (length(switch_ticket_digest) = 64),
    ADD COLUMN switch_ticket_expires_at timestamptz,
    ADD COLUMN switch_ticket_used_at timestamptz,
    ADD COLUMN switch_subject text;

ALTER TABLE link_consent_challenges
    ADD CONSTRAINT link_consent_challenges_switch_expiry_pair
        CHECK ((switch_ticket_digest IS NULL) = (switch_ticket_expires_at IS NULL)),
    ADD CONSTRAINT link_consent_challenges_switch_subject_pair
        CHECK ((switch_ticket_digest IS NULL) = (switch_subject IS NULL)),
    ADD CONSTRAINT link_consent_challenges_switch_used_needs_ticket
        CHECK (switch_ticket_used_at IS NULL OR switch_ticket_digest IS NOT NULL);
