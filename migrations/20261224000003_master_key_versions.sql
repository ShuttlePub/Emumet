-- E1 S2 (E1-P A3, K2-05 / SC-5): master key password versions, the write gate, the observation
-- table, and the audit / notification outboxes S2 writes.
--
-- A master key password "version" is identified by a fingerprint (Argon2id of the password and the
-- version's salt), never by a file name. The state row (lock point (5), exactly one row, created
-- here) holds the one version new ciphertext is written under (write_version) and a generation
-- counter. write_version stays NULL until the first start initialises it.

CREATE TABLE "master_key_versions" (
  "id" BIGINT PRIMARY KEY CHECK ("id" >= 1),
  "salt" BYTEA NOT NULL CHECK (octet_length("salt") >= 16),
  "fingerprint" BYTEA NOT NULL CHECK (octet_length("fingerprint") = 32),
  "state" TEXT NOT NULL DEFAULT 'live' CHECK ("state" IN ('live', 'lost')),
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE ("fingerprint", "salt")
);

CREATE TABLE "master_key_state" (
  "singleton" BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK ("singleton"),
  "write_version" BIGINT REFERENCES "master_key_versions" ("id"),
  "gen" BIGINT NOT NULL DEFAULT 0 CHECK ("gen" >= 0)
);
INSERT INTO "master_key_state" ("singleton") VALUES (TRUE);

-- Observations (lock point (6)): one row per process start id, deleted after a day. heartbeat_at is
-- liveness; t0, v_gen, v_epochs, v_versions, v_slots and v_degraded are the last verified result
-- (what the process could see of the master key password files at t0, and what it concluded).
CREATE TABLE "master_key_observations" (
  "boot_id" TEXT PRIMARY KEY CHECK ("boot_id" <> ''),
  "process_label" TEXT NOT NULL DEFAULT '',
  "started_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  "heartbeat_at" TIMESTAMPTZ NOT NULL,
  "t0" TIMESTAMPTZ,
  "v_gen" BIGINT,
  "v_epochs" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "v_versions" BIGINT[] NOT NULL DEFAULT '{}',
  "v_slots" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "v_degraded" BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX "idx_master_key_observations_heartbeat" ON "master_key_observations" ("heartbeat_at");

-- Per key: the version the ciphertext is written under, and the mark of a key that cannot be
-- decrypted ('aead': the ciphertext does not authenticate under its version; 'version_lost': the
-- version was declared lost). A marked key never signs.
ALTER TABLE "profile_signing_keys"
  ADD COLUMN "pw_version" BIGINT REFERENCES "master_key_versions" ("id"),
  ADD COLUMN "undecryptable_at" TIMESTAMPTZ,
  ADD COLUMN "undecryptable_reason" TEXT CHECK ("undecryptable_reason" IN ('aead', 'version_lost')),
  ADD CONSTRAINT "profile_signing_keys_mark_complete"
    CHECK (("undecryptable_at" IS NULL) = ("undecryptable_reason" IS NULL));
ALTER TABLE "instance_signing_keys"
  ADD COLUMN "pw_version" BIGINT REFERENCES "master_key_versions" ("id"),
  ADD COLUMN "undecryptable_at" TIMESTAMPTZ,
  ADD COLUMN "undecryptable_reason" TEXT CHECK ("undecryptable_reason" IN ('aead', 'version_lost')),
  ADD CONSTRAINT "instance_signing_keys_mark_complete"
    CHECK (("undecryptable_at" IS NULL) = ("undecryptable_reason" IS NULL));

-- G2: ciphertext always has a version. NOT VALID so that old rows (written before versions existed)
-- do not fail the migration; the first start refuses to initialise over them (unversioned_ciphertext).
ALTER TABLE "profile_signing_keys"
  ADD CONSTRAINT "profile_signing_keys_ciphertext_has_version"
    CHECK ("encrypted_private_key" IS NULL OR "pw_version" IS NOT NULL) NOT VALID;
ALTER TABLE "instance_signing_keys"
  ADD CONSTRAINT "instance_signing_keys_ciphertext_has_version"
    CHECK ("encrypted_private_key" IS NULL OR "pw_version" IS NOT NULL) NOT VALID;

-- Partial indexes for the degraded-state test: active, unmarked keys that still have ciphertext,
-- looked up by the version they are written under.
CREATE INDEX "idx_profile_signing_keys_usable_version" ON "profile_signing_keys" ("pw_version")
  WHERE "activated_at" IS NOT NULL AND "retired_at" IS NULL AND "revoked_at" IS NULL
    AND "encrypted_private_key" IS NOT NULL AND "undecryptable_at" IS NULL;
CREATE INDEX "idx_instance_signing_keys_usable_version" ON "instance_signing_keys" ("pw_version")
  WHERE "activated_at" IS NOT NULL AND "retired_at" IS NULL AND "revoked_at" IS NULL
    AND "encrypted_private_key" IS NOT NULL AND "undecryptable_at" IS NULL;

-- G1: the write gate. Writing ciphertext (insert, or an update of the ciphertext / version) takes
-- the state row (5) FOR SHARE and rejects the write unless the row is initialised and the key is
-- written under exactly write_version. A transaction that holds (5) FOR UPDATE (initialisation,
-- the start of a re-encryption, a declaration) therefore waits for in-flight writers, and a writer
-- that started under an older version fails with SQLSTATE EKW01 and must be retried as a whole.
-- Erasing (ciphertext NULL) is not gated. The trigger name sorts after key_10_owner_state.
CREATE FUNCTION key_write_gate() RETURNS trigger AS $$
DECLARE
  current_write_version BIGINT;
BEGIN
  SELECT "write_version" INTO current_write_version
  FROM "master_key_state" WHERE "singleton" FOR SHARE;
  IF NOT FOUND
     OR current_write_version IS NULL
     OR NEW."pw_version" IS NULL
     OR NEW."pw_version" IS DISTINCT FROM current_write_version THEN
    RAISE EXCEPTION 'key ciphertext must be written under the current master key write version'
      USING ERRCODE = 'EKW01';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER key_20_write_gate
  BEFORE INSERT OR UPDATE OF "encrypted_private_key", "pw_version" ON "profile_signing_keys"
  FOR EACH ROW WHEN (NEW."encrypted_private_key" IS NOT NULL)
  EXECUTE FUNCTION key_write_gate();
CREATE TRIGGER key_20_write_gate
  BEFORE INSERT OR UPDATE OF "encrypted_private_key", "pw_version" ON "instance_signing_keys"
  FOR EACH ROW WHEN (NEW."encrypted_private_key" IS NOT NULL)
  EXECUTE FUNCTION key_write_gate();

-- Instance keys: ciphertext may change only by re-encryption under another version, or be erased.
CREATE OR REPLACE FUNCTION instance_signing_keys_reject_material_change() RETURNS trigger AS $$
BEGIN
  IF NEW."id" IS DISTINCT FROM OLD."id"
     OR NEW."singleton" IS DISTINCT FROM OLD."singleton"
     OR NEW."algorithm" IS DISTINCT FROM OLD."algorithm"
     OR NEW."public_key_pem" IS DISTINCT FROM OLD."public_key_pem"
     OR NEW."key_id_uri" IS DISTINCT FROM OLD."key_id_uri"
     OR NEW."created_at" IS DISTINCT FROM OLD."created_at"
     OR NEW."scheme" IS DISTINCT FROM OLD."scheme" THEN
    RAISE EXCEPTION 'instance signing key material and identifiers are immutable'
      USING ERRCODE = 'restrict_violation';
  END IF;
  IF OLD."encrypted_private_key" IS NULL AND NEW."encrypted_private_key" IS NOT NULL THEN
    RAISE EXCEPTION 'an erased instance signing key cannot get its ciphertext back'
      USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW."encrypted_private_key" IS NOT NULL
     AND NEW."encrypted_private_key" IS DISTINCT FROM OLD."encrypted_private_key"
     AND NEW."pw_version" IS NOT DISTINCT FROM OLD."pw_version" THEN
    RAISE EXCEPTION 'instance key ciphertext changes only by re-encryption under another version'
      USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Notifications (outbox, sent by E2) and audit events written in the same transaction as their
-- cause. A notification is open until resolved_at is set; at most one open row per (kind, target).
CREATE TABLE "key_notifications" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "kind" TEXT NOT NULL CHECK ("kind" <> ''),
  "target" TEXT NOT NULL CHECK ("target" <> ''),
  "reason" TEXT NOT NULL DEFAULT '',
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  "resolved_at" TIMESTAMPTZ
);
CREATE UNIQUE INDEX "key_notifications_one_open_per_target"
  ON "key_notifications" ("kind", "target") WHERE "resolved_at" IS NULL;

CREATE TABLE "key_events" (
  "id" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "kind" TEXT NOT NULL CHECK ("kind" <> ''),
  "initiator" TEXT NOT NULL CHECK ("initiator" IN ('system', 'admin', 'cli', 'test')),
  "operation_id" BIGINT,
  "reason" TEXT NOT NULL DEFAULT '',
  "detail" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "occurred_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE FUNCTION key_events_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'key_events rows are append-only (%)', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER key_events_no_change
  BEFORE UPDATE OR DELETE ON "key_events"
  FOR EACH ROW EXECUTE FUNCTION key_events_append_only();
