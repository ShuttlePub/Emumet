-- E1 S3 (E1-R B1 / R3): delivery of a key rotation's Update activity and the per-job decision that the
-- counts of a rotation are built from.
--
-- A job of type 'Update' belongs to a rotation unit. Its signing key is fixed when it is created
-- (the old key for a normal rotation, the new key for an immediate one) and every job records the
-- key that actually signed when its send was permitted (signing_key_id / signing_key_revision).
-- unauthorized_count is the number of HTTP 401 responses (E1-R RT1): it is not part of
-- attempt_count's meaning for other failures.

ALTER TABLE "profile_delivery_jobs" DROP CONSTRAINT "chk_profile_delivery_jobs_activity_type";
ALTER TABLE "profile_delivery_jobs"
  ADD CONSTRAINT "chk_profile_delivery_jobs_activity_type"
    CHECK (activity_type IN ('Follow', 'Accept', 'Reject', 'Undo', 'Block', 'Update'));

ALTER TABLE "profile_delivery_jobs"
  ADD COLUMN "key_operation_id" BIGINT REFERENCES "key_operations" ("id"),
  ADD COLUMN "key_unit_id" BIGINT REFERENCES "key_rotation_units" ("id"),
  ADD COLUMN "signing_key_id" TEXT,
  ADD COLUMN "signing_key_revision" BIGINT,
  ADD COLUMN "owner_gen" BIGINT,
  ADD COLUMN "send_permitted_at" TIMESTAMPTZ,
  ADD COLUMN "unauthorized_count" INTEGER NOT NULL DEFAULT 0 CHECK ("unauthorized_count" >= 0);
-- An Update is fixed to a rotation unit and to the key that signs it.
ALTER TABLE "profile_delivery_jobs"
  ADD CONSTRAINT "chk_profile_delivery_jobs_key_update" CHECK (
    ("activity_type" = 'Update') = ("key_unit_id" IS NOT NULL)
      AND ("key_unit_id" IS NULL) = ("key_operation_id" IS NULL));
CREATE INDEX "idx_profile_delivery_jobs_key_unit"
  ON "profile_delivery_jobs" ("key_unit_id") WHERE "key_unit_id" IS NOT NULL;

-- One row per job of a rotation unit once it reaches an end: delivered, failed, cancelled, or
-- deleted (the sender Profile row was removed and the job cascaded away). No foreign keys, so that
-- the decision outlives the job. decided_at is the time of the transition itself (E1-R TM5), taken
-- under the job row lock; the first writer wins (ON CONFLICT DO NOTHING).
CREATE TABLE "key_delivery_outcomes" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "job_id" BIGINT NOT NULL UNIQUE,
  "unit_id" BIGINT NOT NULL,
  "outcome" TEXT NOT NULL CHECK ("outcome" IN ('delivered', 'failed', 'cancelled', 'deleted')),
  "reason" TEXT NOT NULL DEFAULT '',
  "decided_at" TIMESTAMPTZ NOT NULL
);
CREATE INDEX "idx_key_delivery_outcomes_unit" ON "key_delivery_outcomes" ("unit_id", "decided_at");

CREATE FUNCTION key_delivery_outcome_on_update() RETURNS trigger AS $$
BEGIN
  INSERT INTO "key_delivery_outcomes" ("job_id", "unit_id", "outcome", "reason", "decided_at")
  VALUES (NEW."id", NEW."key_unit_id", NEW."state",
          COALESCE(NEW."failure_reason", NEW."cancel_reason", ''), emumet_key_clock())
  ON CONFLICT ("job_id") DO NOTHING;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER key_delivery_outcome_on_update
  AFTER UPDATE OF "state" ON "profile_delivery_jobs"
  FOR EACH ROW
  WHEN (NEW."key_unit_id" IS NOT NULL
        AND NEW."state" IN ('delivered', 'failed', 'cancelled')
        AND OLD."state" NOT IN ('delivered', 'failed', 'cancelled'))
  EXECUTE FUNCTION key_delivery_outcome_on_update();

CREATE FUNCTION key_delivery_outcome_on_delete() RETURNS trigger AS $$
BEGIN
  INSERT INTO "key_delivery_outcomes" ("job_id", "unit_id", "outcome", "reason", "decided_at")
  VALUES (OLD."id", OLD."key_unit_id", 'deleted', 'sender_deleted', emumet_key_clock())
  ON CONFLICT ("job_id") DO NOTHING;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER key_delivery_outcome_on_delete
  AFTER DELETE ON "profile_delivery_jobs"
  FOR EACH ROW
  WHEN (OLD."key_unit_id" IS NOT NULL AND OLD."state" NOT IN ('delivered', 'failed', 'cancelled'))
  EXECUTE FUNCTION key_delivery_outcome_on_delete();
