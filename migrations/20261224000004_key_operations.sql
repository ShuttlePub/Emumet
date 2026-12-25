-- E1 S3 (E1-R A1 / R1, E1-0 1.3 / 2.1 / 5.4): rotation operations, their target reservations, and the
-- batches and units a rotation works through. A single rotation is a batch of one unit (E1-R ST1); S4
-- adds the bulk logic on the same tables.
--
-- Lock order (E1-0 1.5): (1) key_ops_control -> (2) key_operations (and its batches / units) ->
-- (3) key_owner_state -> (4) key rows -> (5) master_key_state -> (6) observations -> (7) delivery jobs.
--
-- The time source of every rotation decision is emumet_key_clock() (E1-R TM). It is clock_timestamp()
-- and is replaced only in an isolated test database.

CREATE FUNCTION emumet_key_clock() RETURNS TIMESTAMPTZ
LANGUAGE sql VOLATILE AS $$ SELECT clock_timestamp() $$;

-- (1): one row; a transaction that changes the set of operations, their state, their reservations
-- or an epoch takes it FOR UPDATE first.
CREATE TABLE "key_ops_control" (
  "singleton" BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK ("singleton"),
  "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO "key_ops_control" ("singleton") VALUES (TRUE);

-- (2): operations. class: 'primary' (normal rotation, bulk, rebuild, re-encryption; at most one
-- unfinished) or 'emergency' (immediate rotation; any number).
CREATE TABLE "key_operations" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "kind" TEXT NOT NULL
    CHECK ("kind" IN ('rotate_profile', 'rotate_instance', 'bulk', 'rebuild', 'reencrypt')),
  "mode" TEXT NOT NULL DEFAULT 'normal' CHECK ("mode" IN ('normal', 'immediate')),
  "class" TEXT NOT NULL CHECK ("class" IN ('primary', 'emergency')),
  "state" TEXT NOT NULL CHECK ("state" IN ('running', 'interrupted', 'completed')),
  "interrupt_reason" TEXT
    CHECK ("interrupt_reason" IN ('next_missing', 'from_missing', 'broken', 'version_missing')),
  "completion" TEXT CHECK ("completion" IN ('done', 'ended_by_recovery')),
  "ended_by_operation_id" BIGINT,
  "phase" TEXT CHECK ("phase" IN ('reencrypting', 'recovery')),
  "stage" TEXT NOT NULL DEFAULT 'preparing',
  "initiator" TEXT NOT NULL CHECK ("initiator" IN ('system', 'admin', 'cli', 'test')),
  "reason" TEXT NOT NULL DEFAULT '',
  "write_version" BIGINT,
  "lease_owner" TEXT,
  "lease_token" TEXT,
  "lease_expires_at" TIMESTAMPTZ,
  "lease_epoch" BIGINT NOT NULL DEFAULT 0 CHECK ("lease_epoch" >= 0),
  "confirm_epoch" BIGINT NOT NULL DEFAULT 0 CHECK ("confirm_epoch" >= 0),
  "result" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "created_at" TIMESTAMPTZ NOT NULL,
  "updated_at" TIMESTAMPTZ NOT NULL,
  "finished_at" TIMESTAMPTZ,
  CONSTRAINT "key_operations_class_matches_mode" CHECK (
    ("class" = 'emergency')
      = ("kind" IN ('rotate_profile', 'rotate_instance') AND "mode" = 'immediate')),
  CONSTRAINT "key_operations_completion_matches_state" CHECK (
    ("state" = 'completed') = ("completion" IS NOT NULL)
      AND ("state" = 'completed') = ("finished_at" IS NOT NULL)),
  CONSTRAINT "key_operations_interrupt_matches_state" CHECK (
    ("state" = 'interrupted') = ("interrupt_reason" IS NOT NULL)),
  CONSTRAINT "key_operations_lease_complete" CHECK (
    ("lease_owner" IS NULL) = ("lease_token" IS NULL)
      AND ("lease_owner" IS NULL) = ("lease_expires_at" IS NULL))
);
-- R5: at most one unfinished primary operation.
CREATE UNIQUE INDEX "key_operations_one_primary"
  ON "key_operations" ((TRUE)) WHERE "class" = 'primary' AND "state" <> 'completed';
CREATE INDEX "idx_key_operations_unfinished" ON "key_operations" ("id") WHERE "state" <> 'completed';

-- (2): batches and units of a rotation (children of an operation; locked with it).
-- stage of a batch: pending -> preparing -> locked (rotations with a lock) -> switching -> finished.
CREATE TABLE "key_rotation_batches" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "operation_id" BIGINT NOT NULL REFERENCES "key_operations" ("id"),
  "seq" INTEGER NOT NULL CHECK ("seq" >= 1),
  "stage" TEXT NOT NULL DEFAULT 'pending'
    CHECK ("stage" IN ('pending', 'preparing', 'locked', 'settled', 'finished')),
  "locked_at" TIMESTAMPTZ,
  "deadline" TIMESTAMPTZ,
  "settled_at" TIMESTAMPTZ,
  "switch_due" TIMESTAMPTZ,
  "switched_at" TIMESTAMPTZ,
  "finished_at" TIMESTAMPTZ,
  UNIQUE ("operation_id", "seq")
);

-- stage of a unit: pending -> prepared -> locked (or published for an instance) -> ended. outcome is
-- set when the unit ends: switched, superseded, skipped_marked, no_actor, restricted.
-- owner_kind 'instance' has owner_id 0. The key ids are TEXT: a Profile key id as decimal digits, an
-- instance key id as its 32 hex characters.
CREATE TABLE "key_rotation_units" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "operation_id" BIGINT NOT NULL REFERENCES "key_operations" ("id"),
  "batch_id" BIGINT NOT NULL REFERENCES "key_rotation_batches" ("id"),
  "owner_kind" TEXT NOT NULL CHECK ("owner_kind" IN ('profile', 'instance')),
  "owner_id" BIGINT NOT NULL CHECK ("owner_id" >= 0),
  "old_key_id" TEXT NOT NULL,
  "old_key_revision" BIGINT NOT NULL,
  "new_key_id" TEXT,
  "planned_opaque" TEXT NOT NULL,
  "activity_id" TEXT,
  "stage" TEXT NOT NULL DEFAULT 'pending'
    CHECK ("stage" IN ('pending', 'prepared', 'locked', 'published', 'ended')),
  "outcome" TEXT
    CHECK ("outcome" IN ('switched', 'superseded', 'skipped_marked', 'no_actor', 'restricted')),
  "frozen_b_u" TIMESTAMPTZ,
  "frozen_reason" TEXT,
  "settled_at" TIMESTAMPTZ,
  "switched_at" TIMESTAMPTZ,
  "revoke_after" TIMESTAMPTZ,
  "counts" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "ended_at" TIMESTAMPTZ,
  CHECK (("owner_kind" = 'instance') = ("owner_id" = 0)),
  CHECK (("stage" = 'ended') = ("outcome" IS NOT NULL))
);
CREATE INDEX "idx_key_rotation_units_batch" ON "key_rotation_units" ("batch_id");
CREATE INDEX "idx_key_rotation_units_operation" ON "key_rotation_units" ("operation_id");

-- Reservations (0-2.1). One unreleased reservation per target; reservations are taken and released
-- only by transactions that hold (1).
CREATE TABLE "key_operation_targets" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "operation_id" BIGINT NOT NULL REFERENCES "key_operations" ("id"),
  "kind" TEXT NOT NULL CHECK ("kind" IN ('operation', 'item', 'request')),
  "target" TEXT NOT NULL CHECK ("target" ~ '^(profile:[0-9]+|instance)$'),
  "unit_id" BIGINT REFERENCES "key_rotation_units" ("id"),
  "acquired_at" TIMESTAMPTZ NOT NULL,
  "released_at" TIMESTAMPTZ
);
CREATE UNIQUE INDEX "key_operation_targets_one_holder"
  ON "key_operation_targets" ("target") WHERE "released_at" IS NULL;
CREATE INDEX "idx_key_operation_targets_operation" ON "key_operation_targets" ("operation_id");

-- The owner lock of a rotation refers to its operation.
ALTER TABLE "key_owner_state"
  ADD CONSTRAINT "key_owner_state_lock_op_fk"
    FOREIGN KEY ("lock_op_id") REFERENCES "key_operations" ("id");

-- Lifecycle audit: a started and a finished row per operation are written by the rotation code in the
-- transaction that causes them (key_events itself is append-only).
