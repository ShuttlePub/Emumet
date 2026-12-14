-- link-consent-server (U1): link rows become OAuth-consent grants (client, permissions, grant),
-- plus the consent attempt/submission/challenge ledgers, the link audit table and
-- post_relay_bodies.audience_private. See docs/home-links.md and docs/contracts/link-consent-api/.

-- ---------------------------------------------------------------------------------------------
-- 1. profile_links: client, snapshot, permissions, grant. trust_mode is replaced by permissions.
-- ---------------------------------------------------------------------------------------------
ALTER TABLE profile_links
    ADD COLUMN client_id text,
    ADD COLUMN connect_url text,
    ADD COLUMN client_name text,
    ADD COLUMN client_official boolean NOT NULL DEFAULT false,
    ADD COLUMN private_requested boolean NOT NULL DEFAULT false,
    ADD COLUMN perm_sign boolean NOT NULL DEFAULT false,
    ADD COLUMN perm_receive boolean NOT NULL DEFAULT false,
    ADD COLUMN perm_receive_private boolean NOT NULL DEFAULT false,
    ADD COLUMN perm_collection boolean NOT NULL DEFAULT false,
    ADD COLUMN grant_id text,
    ADD COLUMN grant_seq bigint NOT NULL DEFAULT 0,
    ADD COLUMN grant_subject text,
    ADD COLUMN grant_consent_id text;

-- Old trust_mode = 3 rows (active and unlinked, none deleted): sign, receive and collection are
-- kept; the private setting is off and the client never asked for it (D103). Old rows carry no
-- client_id, so they are never "the same client" as a consenting one.
UPDATE profile_links
   SET perm_sign = true, perm_receive = true, perm_collection = true,
       perm_receive_private = false, private_requested = false
 WHERE trust_mode = 3;

DROP INDEX profile_links_one_active_home;
ALTER TABLE profile_links DROP COLUMN trust_mode;

ALTER TABLE profile_links
    ADD CONSTRAINT profile_links_client_id_len CHECK (client_id IS NULL OR length(client_id) BETWEEN 1 AND 256),
    ADD CONSTRAINT profile_links_private_needs_receive CHECK (NOT perm_receive_private OR perm_receive),
    ADD CONSTRAINT profile_links_collection_needs_sign CHECK (NOT perm_collection OR perm_sign),
    ADD CONSTRAINT profile_links_private_needs_request CHECK (NOT perm_receive_private OR private_requested),
    ADD CONSTRAINT profile_links_consent_grant CHECK (client_id IS NULL OR (
        grant_id IS NOT NULL AND grant_subject IS NOT NULL AND grant_consent_id IS NOT NULL AND grant_seq >= 1)),
    ADD CONSTRAINT profile_links_unlink_reason CHECK (
        unlink_reason IS NULL OR unlink_reason IN ('owner', 'account_deactivated', 'operator'));

-- One active link per (Profile, client); one active collection holder per Profile (C-07).
CREATE UNIQUE INDEX profile_links_one_active_per_client ON profile_links(profile_id, client_id)
    WHERE state = 'active' AND client_id IS NOT NULL;
CREATE UNIQUE INDEX profile_links_one_active_collection ON profile_links(profile_id)
    WHERE state = 'active' AND perm_collection;

-- ---------------------------------------------------------------------------------------------
-- 2. Audit (shared with the link management flow: B writes link_unlinked / link_private_changed).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE link_audits (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('link_consented', 'link_unlinked', 'link_private_changed')),
    link_id text NOT NULL REFERENCES profile_links(id),
    profile_id bigint NOT NULL,
    actor_account_id bigint NOT NULL,
    actor_subject text,
    -- NULL for an individual Profile.
    actor_role text CHECK (actor_role IS NULL OR actor_role IN ('owner', 'admin', 'member')),
    before_value jsonb,
    after_value jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX link_audits_link ON link_audits(link_id, id);
CREATE INDEX link_audits_profile ON link_audits(profile_id, id);

-- ---------------------------------------------------------------------------------------------
-- 3. Consent ledgers.
-- ---------------------------------------------------------------------------------------------
-- A GET that Emumet verified against Hydra: the only source of `return_origin` (browser input is
-- never used). Digests only; the challenge itself is never stored.
CREATE TABLE link_consent_challenges (
    challenge_digest text PRIMARY KEY CHECK (length(challenge_digest) = 64),
    client_id text NOT NULL,
    origin text NOT NULL,
    expires_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX link_consent_challenges_expiry ON link_consent_challenges(expires_at);

-- The one commit per challenge: its business content and the content Hydra is asked to accept.
-- committed = DB committed, no verifier stored; verified = verifier (redirect_to) stored once.
CREATE TABLE link_consent_attempts (
    id text PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 128),
    challenge_digest text NOT NULL UNIQUE CHECK (length(challenge_digest) = 64),
    subject text NOT NULL,
    client_id text NOT NULL,
    origin text NOT NULL,
    profile_id bigint NOT NULL,
    profile_name text NOT NULL,
    link_id text NOT NULL REFERENCES profile_links(id),
    submission_id text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('new', 'required', 'skip')),
    include_private boolean NOT NULL,
    new_grant_id text NOT NULL,
    accept_content jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('committed', 'verified')),
    redirect_to text,
    accept_lease_until timestamptz,
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    verified_at timestamptz,
    CHECK ((state = 'verified') = (redirect_to IS NOT NULL)),
    CHECK ((state = 'verified') = (verified_at IS NOT NULL))
);

-- One row per (challenge, submission id): the pre-commit decision or the committed attempt.
CREATE TABLE link_consent_submissions (
    challenge_digest text NOT NULL CHECK (length(challenge_digest) = 64),
    submission_id text NOT NULL CHECK (length(submission_id) BETWEEN 1 AND 256),
    subject text NOT NULL,
    body_digest text NOT NULL,
    result text NOT NULL CHECK (result IN
        ('committed', 'collection_moved', 'selection_stale', 'not_permitted', 'profile_unavailable')),
    profile_name text,
    attempt_id text REFERENCES link_consent_attempts(id),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (challenge_digest, submission_id),
    CHECK ((result = 'committed') = (attempt_id IS NOT NULL))
);

-- ---------------------------------------------------------------------------------------------
-- 4. post_relay_bodies.audience_private (S1). NULL = not classified, treated as private.
--    private  : the activity (or its embedded object) is addressed (to/cc) and none is Public.
--    public   : some to/cc is Public, or no addressing at all (control activities such as Undo).
--    NULL     : the stored body cannot be parsed.
-- ---------------------------------------------------------------------------------------------
ALTER TABLE post_relay_bodies ADD COLUMN audience_private boolean;

CREATE FUNCTION pg_temp.classify_relay_audience(env bytea) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    act jsonb;
    holder jsonb;
    addressed boolean := false;
    public_seen boolean := false;
    k text;
    v jsonb;
    e jsonb;
BEGIN
    act := convert_from(decode(convert_from(env, 'UTF8')::jsonb -> 'activity' ->> 'raw_body', 'base64'), 'UTF8')::jsonb;
    IF jsonb_typeof(act) <> 'object' THEN
        RETURN NULL;
    END IF;
    FOR holder IN SELECT x FROM (VALUES (act),
            (CASE WHEN jsonb_typeof(act -> 'object') = 'object' THEN act -> 'object' END)) AS t(x)
            WHERE x IS NOT NULL LOOP
        FOREACH k IN ARRAY ARRAY['to', 'cc'] LOOP
            v := holder -> k;
            IF v IS NULL OR jsonb_typeof(v) = 'null' THEN
                CONTINUE;
            END IF;
            addressed := true;
            IF jsonb_typeof(v) = 'string' THEN
                IF (v #>> '{}') IN ('https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public') THEN
                    public_seen := true;
                END IF;
            ELSIF jsonb_typeof(v) = 'array' THEN
                FOR e IN SELECT jsonb_array_elements(v) LOOP
                    IF jsonb_typeof(e) = 'string'
                       AND (e #>> '{}') IN ('https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public') THEN
                        public_seen := true;
                    END IF;
                END LOOP;
            END IF;
        END LOOP;
    END LOOP;
    RETURN addressed AND NOT public_seen;
EXCEPTION WHEN others THEN
    RETURN NULL;
END $$;

ALTER TABLE post_relay_bodies DISABLE TRIGGER post_relay_immutable_body;
UPDATE post_relay_bodies SET audience_private = pg_temp.classify_relay_audience(envelope);
ALTER TABLE post_relay_bodies ENABLE TRIGGER post_relay_immutable_body;

-- ---------------------------------------------------------------------------------------------
-- 5. Cancel the unsent private / unclassified bodies of every migrated link (their private
--    setting is off). Mirrors remove_body: quota, link usage and operation counters are released.
--    Bodies of unlinked/old-generation links were already released by the unlink cancellation.
-- ---------------------------------------------------------------------------------------------
CREATE TEMP TABLE migration_cancelled_bodies ON COMMIT DROP AS
SELECT b.receipt, b.profile_id, b.link_id, b.logical_bytes,
       (j.receipt IS NOT NULL AND j.operation_id IS NULL) AS auto_job,
       j.operation_id
  FROM post_relay_bodies b
  JOIN profile_links l ON l.id = b.link_id AND l.state = 'active' AND l.generation = b.generation
  LEFT JOIN post_relay_jobs j ON j.receipt = b.receipt
 WHERE b.audience_private IS DISTINCT FROM false AND NOT l.perm_receive_private;

UPDATE post_relay_operations o SET cancelled = o.cancelled + c.n
  FROM (SELECT operation_id, count(*) AS n FROM migration_cancelled_bodies
         WHERE operation_id IS NOT NULL GROUP BY operation_id) c
 WHERE o.id = c.operation_id;

UPDATE post_relay_link_usage u
   SET body_count = u.body_count - c.n, body_bytes = u.body_bytes - c.bytes, auto_jobs = u.auto_jobs - c.jobs
  FROM (SELECT link_id, count(*) AS n, sum(logical_bytes) AS bytes, count(*) FILTER (WHERE auto_job) AS jobs
          FROM migration_cancelled_bodies GROUP BY link_id) c
 WHERE u.link_id = c.link_id AND NOT u.released;

UPDATE post_relay_profile_quota q
   SET body_count = q.body_count - c.n, body_bytes = q.body_bytes - c.bytes,
       delivery_rows = q.delivery_rows - 17 * c.jobs, delivery_bytes = q.delivery_bytes - 9216 * c.jobs
  FROM (SELECT profile_id, count(*) AS n, sum(logical_bytes) AS bytes, count(*) FILTER (WHERE auto_job) AS jobs
          FROM migration_cancelled_bodies GROUP BY profile_id) c
 WHERE q.profile_id = c.profile_id;

UPDATE post_relay_quota q
   SET body_count = q.body_count - c.n, body_bytes = q.body_bytes - c.bytes,
       delivery_rows = q.delivery_rows - 17 * c.jobs, delivery_bytes = q.delivery_bytes - 9216 * c.jobs
  FROM (SELECT count(*) AS n, coalesce(sum(logical_bytes), 0) AS bytes,
               count(*) FILTER (WHERE auto_job) AS jobs FROM migration_cancelled_bodies) c
 WHERE q.singleton AND c.n > 0;

UPDATE post_relay_counters SET cancelled = cancelled + (SELECT count(*) FROM migration_cancelled_bodies)
 WHERE singleton;

DELETE FROM post_relay_bodies WHERE receipt IN (SELECT receipt FROM migration_cancelled_bodies);
DELETE FROM post_relay_link_usage WHERE body_count = 0 AND NOT released;
