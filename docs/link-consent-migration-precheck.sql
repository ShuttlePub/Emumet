-- Read-only pre-migration check for migration 20261215000001_link_consent.sql.
-- One row of counts; run it on every environment BEFORE deploying and record the result.
--   psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f docs/link-consent-migration-precheck.sql
-- (It only SELECTs. For extra safety wrap it: BEGIN READ ONLY; \i ...; ROLLBACK;)
SELECT
    (SELECT count(*) FROM profile_links)                                         AS links_total,
    (SELECT count(*) FROM profile_links WHERE state = 'active')                  AS links_active,
    (SELECT count(*) FROM profile_links WHERE state <> 'active')                 AS links_unlinked,
    -- migrated as sign/receive/collection = true, private = false, no client_id
    (SELECT count(*) FROM profile_links WHERE trust_mode = 3)                    AS links_trust_mode_3,
    -- must be 0, otherwise the migration cannot keep these rows as they are
    (SELECT count(*) FROM profile_links WHERE trust_mode IS DISTINCT FROM 3)     AS links_other_trust_mode,
    -- must be 0: the new CHECK only allows owner / account_deactivated / operator
    (SELECT count(*) FROM profile_links
      WHERE unlink_reason IS NOT NULL
        AND unlink_reason NOT IN ('owner', 'account_deactivated', 'operator'))   AS unlink_reason_violations,
    (SELECT count(*) FROM post_relay_bodies)                                     AS bodies_total,
    -- bodies whose link is active at its current generation: the ones the migration may cancel
    (SELECT count(*) FROM post_relay_bodies b
       JOIN profile_links l ON l.id = b.link_id AND l.state = 'active' AND l.generation = b.generation)
                                                                                 AS bodies_of_active_links,
    (SELECT count(*) FROM post_relay_jobs)                                       AS jobs,
    (SELECT count(*) FROM post_relay_dead_letters)                               AS dead_letters,
    (SELECT cancelled FROM post_relay_counters WHERE singleton)                  AS counter_cancelled;
