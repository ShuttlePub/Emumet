-- Pre-migration check for migration 20261215000001_link_consent.sql (LC-01: lead decision, this scope).
-- Run it on every environment BEFORE deploying and keep the output (docs/home-links.md has the
-- procedure, the pass criteria and the comparison with link-consent-migration-postcheck.sql):
--   psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f docs/link-consent-migration-precheck.sql
-- It never writes to a table: it only SELECTs and creates one function in pg_temp (the session's
-- temporary schema; gone when the session ends). Because of that function it cannot run in a
-- READ ONLY transaction.
--
-- The classifier below is the migration's own function, character for character (a test compares the
-- two texts): public = the activity itself has a Public address in its own to/cc, private = any other
-- readable body, unclassified = unreadable.
CREATE FUNCTION pg_temp.classify_relay_audience(env bytea) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    act jsonb;
    k text;
    v jsonb;
    e jsonb;
BEGIN
    act := convert_from(decode(convert_from(env, 'UTF8')::jsonb -> 'activity' ->> 'raw_body', 'base64'), 'UTF8')::jsonb;
    IF act IS NULL OR jsonb_typeof(act) IS DISTINCT FROM 'object' THEN
        RETURN NULL;
    END IF;
    FOREACH k IN ARRAY ARRAY['to', 'cc'] LOOP
        v := act -> k;
        IF v IS NULL THEN
            CONTINUE;
        END IF;
        IF jsonb_typeof(v) = 'string' THEN
            IF (v #>> '{}') IN ('https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public') THEN
                RETURN false;
            END IF;
        ELSIF jsonb_typeof(v) = 'array' THEN
            FOR e IN SELECT jsonb_array_elements(v) LOOP
                IF jsonb_typeof(e) = 'string'
                   AND (e #>> '{}') IN ('https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public') THEN
                    RETURN false;
                END IF;
            END LOOP;
        END IF;
    END LOOP;
    RETURN true;
EXCEPTION WHEN others THEN
    RETURN NULL;
END $$;
-- One result set: (section, k1, k2, n).
--   links  / <name>              : link counts (the two must-be-0 rows must be 0 for the migration as written)
--   bodies / <scope> / <class>   : stored relay bodies by class and scope
--       scope active_link_current_generation : the body's link is active at the body's generation
--                                              (the migration cancels the private/unclassified ones here)
--       scope other                          : every other body (kept as it is)
--   misc   / <name>              : jobs, dead letters, the cancelled counter
WITH classified AS (
    SELECT CASE
               WHEN l.id IS NOT NULL AND l.state = 'active' AND l.generation = b.generation
                   THEN 'active_link_current_generation'
               ELSE 'other'
           END AS scope,
           CASE pg_temp.classify_relay_audience(b.envelope)
               WHEN false THEN 'public'
               WHEN true THEN 'private'
               ELSE 'unclassified'
           END AS class
      FROM post_relay_bodies b
      LEFT JOIN profile_links l ON l.id = b.link_id
)
SELECT 'links' AS section, k AS k1, ''::text AS k2, n
  FROM (VALUES
      ('total',                    (SELECT count(*) FROM profile_links)),
      ('active',                   (SELECT count(*) FROM profile_links WHERE state = 'active')),
      ('unlinked',                 (SELECT count(*) FROM profile_links WHERE state <> 'active')),
      -- migrated as sign/receive/collection = true, private = false, private_requested = false, no client_id
      ('trust_mode_3',             (SELECT count(*) FROM profile_links WHERE trust_mode = 3)),
      -- must be 0, otherwise the migration cannot keep these rows as they are
      ('other_trust_mode',         (SELECT count(*) FROM profile_links WHERE trust_mode IS DISTINCT FROM 3)),
      -- must be 0: the new CHECK only allows owner / account_deactivated / operator
      ('unlink_reason_violations', (SELECT count(*) FROM profile_links
                                     WHERE unlink_reason IS NOT NULL
                                       AND unlink_reason NOT IN ('owner', 'account_deactivated', 'operator')))
  ) v(k, n)
UNION ALL
SELECT 'bodies', s.scope, c.class, count(x.scope)
  FROM (VALUES ('active_link_current_generation'), ('other')) s(scope)
  CROSS JOIN (VALUES ('public'), ('private'), ('unclassified')) c(class)
  LEFT JOIN classified x ON x.scope = s.scope AND x.class = c.class
 GROUP BY s.scope, c.class
UNION ALL
SELECT 'misc', k, '', n
  FROM (VALUES
      ('jobs',              (SELECT count(*) FROM post_relay_jobs)),
      ('dead_letters',      (SELECT count(*) FROM post_relay_dead_letters)),
      ('counter_cancelled', (SELECT cancelled FROM post_relay_counters WHERE singleton))
  ) v(k, n)
ORDER BY 1, 2, 3;
