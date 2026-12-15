-- Post-migration check for migration 20261215000001_link_consent.sql (LC-01: lead decision, this scope).
-- Run it on the same environment right AFTER the migration (before new consents and relay traffic
-- change the numbers) and compare it with the output of link-consent-migration-precheck.sql:
--   psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f docs/link-consent-migration-postcheck.sql
-- Read-only (SELECT only). Same result shape as the precheck: (section, k1, k2, n). Bodies are
-- classified by the stored audience_private (false = public, true = private, NULL = unclassified)
-- and by the same two scopes as in the precheck.
SELECT 'links' AS section, k AS k1, ''::text AS k2, n
  FROM (VALUES
      ('total',    (SELECT count(*) FROM profile_links)),
      ('active',   (SELECT count(*) FROM profile_links WHERE state = 'active')),
      ('unlinked', (SELECT count(*) FROM profile_links WHERE state <> 'active')),
      -- every migrated row: sign + receive + collection on, private off and never requested, no client_id
      ('migrated_rows_with_the_three_permissions_and_private_off',
          (SELECT count(*) FROM profile_links
            WHERE client_id IS NULL AND perm_sign AND perm_receive AND perm_collection
              AND NOT perm_receive_private AND NOT private_requested))
  ) v(k, n)
UNION ALL
SELECT 'bodies', s.scope, c.class, count(x.scope)
  FROM (VALUES ('active_link_current_generation'), ('other')) s(scope)
  CROSS JOIN (VALUES ('public'), ('private'), ('unclassified')) c(class)
  LEFT JOIN (
      SELECT CASE
                 WHEN l.id IS NOT NULL AND l.state = 'active' AND l.generation = b.generation
                     THEN 'active_link_current_generation'
                 ELSE 'other'
             END AS scope,
             CASE b.audience_private WHEN false THEN 'public' WHEN true THEN 'private' ELSE 'unclassified' END AS class
        FROM post_relay_bodies b
        LEFT JOIN profile_links l ON l.id = b.link_id
  ) x ON x.scope = s.scope AND x.class = c.class
 GROUP BY s.scope, c.class
UNION ALL
SELECT 'misc', k, '', n
  FROM (VALUES
      ('jobs',              (SELECT count(*) FROM post_relay_jobs)),
      ('dead_letters',      (SELECT count(*) FROM post_relay_dead_letters)),
      ('counter_cancelled', (SELECT cancelled FROM post_relay_counters WHERE singleton))
  ) v(k, n)
ORDER BY 1, 2, 3;
