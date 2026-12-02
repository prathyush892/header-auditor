-- Public share links and badges (roadmap step 22).

-- AlterTable
ALTER TABLE "sites" ADD COLUMN "share_id" VARCHAR(43),
ADD COLUMN "shared_at" TIMESTAMPTZ(3);

-- CreateIndex
CREATE UNIQUE INDEX "sites_share_id_key" ON "sites"("share_id");

-- ---------------------------------------------------------------------------
-- Hand-written (see prisma/migrations/README.md)
-- ---------------------------------------------------------------------------

-- 32 random bytes in base64url without padding is exactly 43 characters. A
-- short or guessable value can't be stored even if application code slips.
ALTER TABLE "sites" ADD CONSTRAINT "sites_share_id_format_check"
    CHECK ("share_id" IS NULL OR "share_id" ~ '^[A-Za-z0-9_-]{43}$');

-- A share link always has a creation time, and a time never outlives its link.
ALTER TABLE "sites" ADD CONSTRAINT "sites_shared_at_matches_share_id_check"
    CHECK (
        ("share_id" IS NULL AND "shared_at" IS NULL)
        OR ("share_id" IS NOT NULL AND "shared_at" IS NOT NULL)
    );

-- Only a site whose owner proved control of the domain can be published, so
-- nobody can put a header-auditor report about someone else's site online.
ALTER TABLE "sites" ADD CONSTRAINT "sites_share_requires_verification_check"
    CHECK ("share_id" IS NULL OR "verified_at" IS NOT NULL);
