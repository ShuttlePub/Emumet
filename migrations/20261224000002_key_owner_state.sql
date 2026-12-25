-- E1 S2 (E1-R A1 / EP3): the per-owner state row (lock point (3) of the lock order).
--
-- One row per key owner ('profile' with the Profile id, 'instance' with 0). "gen" counts the
-- lock / switch / unlock transitions of the owner and is what a delivery permission and a state
-- digest compare. The lock columns are written only by the rotation code; no code path takes a lock
-- in S2, so every row keeps lock_op_id NULL. A key insert creates the owner row first (trigger
-- key_10_owner_state, which fires before the write gate key_20_write_gate), so a row exists before
-- the first key of an owner is stored. Existing owners are backfilled.
--
-- lock_op_id is a plain column in S2: the operations table it refers to arrives with S3, which adds
-- the foreign key.
CREATE TABLE "key_owner_state" (
  "owner_kind" TEXT NOT NULL CHECK ("owner_kind" IN ('profile', 'instance')),
  "owner_id" BIGINT NOT NULL CHECK ("owner_id" >= 0),
  "gen" BIGINT NOT NULL DEFAULT 0 CHECK ("gen" >= 0),
  "lock_op_id" BIGINT,
  "locked_at" TIMESTAMPTZ,
  "lock_deadline" TIMESTAMPTZ,
  PRIMARY KEY ("owner_kind", "owner_id"),
  CHECK (("owner_kind" = 'instance') = ("owner_id" = 0)),
  CHECK (("lock_op_id" IS NULL) = ("locked_at" IS NULL))
);

INSERT INTO "key_owner_state" ("owner_kind", "owner_id")
SELECT DISTINCT 'profile', "profile_id" FROM "profile_signing_keys"
ON CONFLICT DO NOTHING;
INSERT INTO "key_owner_state" ("owner_kind", "owner_id")
SELECT 'instance', 0 WHERE EXISTS (SELECT 1 FROM "instance_signing_keys")
ON CONFLICT DO NOTHING;

CREATE FUNCTION key_10_owner_state_profile() RETURNS trigger AS $$
BEGIN
  INSERT INTO "key_owner_state" ("owner_kind", "owner_id") VALUES ('profile', NEW."profile_id")
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION key_10_owner_state_instance() RETURNS trigger AS $$
BEGIN
  INSERT INTO "key_owner_state" ("owner_kind", "owner_id") VALUES ('instance', 0)
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER key_10_owner_state
  BEFORE INSERT ON "profile_signing_keys"
  FOR EACH ROW EXECUTE FUNCTION key_10_owner_state_profile();
CREATE TRIGGER key_10_owner_state
  BEFORE INSERT ON "instance_signing_keys"
  FOR EACH ROW EXECUTE FUNCTION key_10_owner_state_instance();
