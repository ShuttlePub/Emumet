-- E1 S2 (K2-01, key-lifecycle-k2): the lifecycle state of a signing key and the constraints K-1 to K-4.
--
-- A key is in exactly one state, decided from the first column that is set:
--   revoked   (revoked_at):    neither signs nor is published
--   retired   (retired_at):    no longer signs; still published so earlier signatures stay verifiable
--   active    (activated_at):  signs; published
--   published (published_at):  published ahead of its use (instance pre-publication, Profile while locked)
--   prepared  (none of them):  neither signs nor is published
-- The private key ciphertext is erased when a key is retired or revoked (K-3). Rows are never deleted
-- (K-4).
--
-- Existing rows are active (activated_at = created_at) or revoked. Nothing here reads or rewrites
-- ciphertext.

ALTER TABLE "profile_signing_keys"
  ADD COLUMN "scheme" TEXT NOT NULL DEFAULT 'rsa-sha256' CHECK ("scheme" <> ''),
  ADD COLUMN "published_at" TIMESTAMPTZ,
  ADD COLUMN "activated_at" TIMESTAMPTZ,
  ADD COLUMN "retired_at" TIMESTAMPTZ,
  ADD COLUMN "revoke_after" TIMESTAMPTZ,
  ADD COLUMN "erased_at" TIMESTAMPTZ,
  ADD COLUMN "revision" BIGINT NOT NULL DEFAULT 1 CHECK ("revision" >= 1);
ALTER TABLE "profile_signing_keys" ALTER COLUMN "encrypted_private_key" DROP NOT NULL;
UPDATE "profile_signing_keys" SET "activated_at" = "created_at";

ALTER TABLE "instance_signing_keys"
  ADD COLUMN "scheme" TEXT NOT NULL DEFAULT 'rsa-sha256' CHECK ("scheme" <> ''),
  ADD COLUMN "published_at" TIMESTAMPTZ,
  ADD COLUMN "activated_at" TIMESTAMPTZ,
  ADD COLUMN "revoke_after" TIMESTAMPTZ,
  ADD COLUMN "erased_at" TIMESTAMPTZ;
ALTER TABLE "instance_signing_keys" ALTER COLUMN "encrypted_private_key" DROP NOT NULL;
UPDATE "instance_signing_keys" SET "activated_at" = "created_at";

-- K-3: ciphertext is NULL only after retirement or revocation, and erasure is recorded with it.
ALTER TABLE "profile_signing_keys"
  ADD CONSTRAINT "profile_signing_keys_ciphertext_erased_when_ended"
    CHECK ("encrypted_private_key" IS NOT NULL OR "retired_at" IS NOT NULL OR "revoked_at" IS NOT NULL),
  ADD CONSTRAINT "profile_signing_keys_erased_at_matches"
    CHECK (("encrypted_private_key" IS NULL) = ("erased_at" IS NOT NULL));
ALTER TABLE "instance_signing_keys"
  ADD CONSTRAINT "instance_signing_keys_ciphertext_erased_when_ended"
    CHECK ("encrypted_private_key" IS NOT NULL OR "retired_at" IS NOT NULL OR "revoked_at" IS NOT NULL),
  ADD CONSTRAINT "instance_signing_keys_erased_at_matches"
    CHECK (("encrypted_private_key" IS NULL) = ("erased_at" IS NOT NULL));

-- K-1: per (owner, scheme) at most one active key and at most one not yet active key. Ended keys
-- (retired, revoked) are not counted. The first index keeps its old name, the driver maps a violation
-- of it to a concurrency error.
DROP INDEX "profile_signing_keys_one_active_per_profile";
CREATE UNIQUE INDEX "profile_signing_keys_one_active_per_profile"
  ON "profile_signing_keys" ("profile_id", "scheme")
  WHERE "activated_at" IS NOT NULL AND "retired_at" IS NULL AND "revoked_at" IS NULL;
CREATE UNIQUE INDEX "profile_signing_keys_one_unactivated_per_profile"
  ON "profile_signing_keys" ("profile_id", "scheme")
  WHERE "activated_at" IS NULL AND "revoked_at" IS NULL;

DROP INDEX "instance_signing_keys_one_active";
CREATE UNIQUE INDEX "instance_signing_keys_one_active"
  ON "instance_signing_keys" ("singleton", "scheme")
  WHERE "activated_at" IS NOT NULL AND "retired_at" IS NULL AND "revoked_at" IS NULL;
CREATE UNIQUE INDEX "instance_signing_keys_one_unactivated"
  ON "instance_signing_keys" ("singleton", "scheme")
  WHERE "activated_at" IS NULL AND "revoked_at" IS NULL;

-- K-2: a key id URI is never reused.
ALTER TABLE "profile_signing_keys"
  ADD CONSTRAINT "profile_signing_keys_key_id_uri_key" UNIQUE ("key_id_uri");

-- K-4: rows are never deleted. (instance_signing_keys already rejects DELETE and TRUNCATE.)
CREATE FUNCTION profile_signing_keys_reject_delete() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'profile signing key rows are never deleted'
    USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER profile_signing_keys_no_delete
  BEFORE DELETE ON "profile_signing_keys"
  FOR EACH ROW EXECUTE FUNCTION profile_signing_keys_reject_delete();

-- Instance key trigger: the key material and identifiers stay immutable, except that the ciphertext
-- may be erased (NULL) when the key ends, and re-encrypted under a newer master key version (the
-- write gate of the next migration decides which versions are accepted). revision, the state columns
-- and the undecryptable mark change freely.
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
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
