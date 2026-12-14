-- Read-only check AFTER migration 20261215000001_link_consent.sql (same environment as the precheck).
--   psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f docs/link-consent-migration-postcheck.sql
-- Classification of the bodies that remain (true = private, false = public, NULL = unclassified).
SELECT audience_private, count(*) AS bodies FROM post_relay_bodies GROUP BY 1 ORDER BY 1;
-- Migrated links: every old row has sign/receive/collection and no private setting.
SELECT state, perm_sign, perm_receive, perm_collection, perm_receive_private, private_requested,
       client_id IS NULL AS no_client, count(*)
  FROM profile_links GROUP BY 1, 2, 3, 4, 5, 6, 7 ORDER BY 1;
-- Bodies cancelled by the migration = counter_cancelled(after) - counter_cancelled(before).
SELECT cancelled AS counter_cancelled FROM post_relay_counters WHERE singleton;
