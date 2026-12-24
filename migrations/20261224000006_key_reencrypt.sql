-- E1 S5 (E1-P A3, RE3, RE5, RB1; E1-0 1.3 / 5.4): what a re-encryption, a rebuild request (R4) and a
-- C-25 resume need beyond the tables of the S3 migration (which are not changed).
--
-- * held_versions: the master key password versions a C-25 value was accepted for, with the
--   lease_epoch it was accepted under. Only version ids are stored, never a password.
-- * interrupt_causes: the processes an interruption is waiting for (RE3), as a JSON array of
--   {"boot_id": ..., "version": ...}.
ALTER TABLE "key_operations"
  ADD COLUMN "held_versions" JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN "interrupt_causes" JSONB NOT NULL DEFAULT '[]'::jsonb;

-- R4 (E1-0 2.2): a request to rebuild a marked key while a re-encryption is the primary operation.
-- Each request has one batch and one unit under the re-encryption (so that the switch of E1-R SW1
-- applies to it unchanged) and a reservation of kind 'request'. The result is the new keyId, or
-- `ended_by_recovery` when a declaration ended the request.
CREATE TABLE "key_operation_requests" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "operation_id" BIGINT NOT NULL REFERENCES "key_operations" ("id"),
  "unit_id" BIGINT NOT NULL UNIQUE REFERENCES "key_rotation_units" ("id"),
  "owner_kind" TEXT NOT NULL CHECK ("owner_kind" IN ('profile', 'instance')),
  "owner_id" BIGINT NOT NULL CHECK ("owner_id" >= 0),
  "old_key_id" TEXT NOT NULL,
  "planned_opaque" TEXT NOT NULL,
  "state" TEXT NOT NULL DEFAULT 'open' CHECK ("state" IN ('open', 'done', 'ended_by_recovery')),
  "new_key_id_uri" TEXT,
  "created_at" TIMESTAMPTZ NOT NULL,
  "resolved_at" TIMESTAMPTZ,
  CHECK (("owner_kind" = 'instance') = ("owner_id" = 0)),
  CHECK (("state" = 'open') = ("resolved_at" IS NULL))
);
CREATE INDEX "idx_key_operation_requests_operation" ON "key_operation_requests" ("operation_id");
-- A key is in at most one open request.
CREATE UNIQUE INDEX "key_operation_requests_one_open_per_key"
  ON "key_operation_requests" ("owner_kind", "owner_id", "old_key_id") WHERE "state" = 'open';

-- E1-R DE2: a unit ended by a declaration of loss has the outcome `operation_ended`. The set of
-- outcomes of S3 is widened by this one value; nothing else of the unit table changes.
ALTER TABLE "key_rotation_units" DROP CONSTRAINT IF EXISTS "key_rotation_units_outcome_check";
ALTER TABLE "key_rotation_units"
  ADD CONSTRAINT "key_rotation_units_outcome_check" CHECK ("outcome" IN
    ('switched', 'superseded', 'skipped_marked', 'no_actor', 'restricted', 'operation_ended'));
