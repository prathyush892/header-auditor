-- Alert deliveries and webhook signing secrets (roadmap step 23).

-- CreateEnum
CREATE TYPE "AlertDeliveryStatus" AS ENUM ('PENDING', 'SENT', 'FAILED');

-- AlterTable
ALTER TABLE "alert_rules" ADD COLUMN "webhook_secret" VARCHAR(43);

-- CreateTable
CREATE TABLE "alert_deliveries" (
    "id" UUID NOT NULL,
    "rule_id" UUID NOT NULL,
    "scan_id" UUID NOT NULL,
    "dedupe_key" VARCHAR(100) NOT NULL,
    "status" "AlertDeliveryStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" SMALLINT NOT NULL DEFAULT 1,
    "error" VARCHAR(500),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL,
    "sent_at" TIMESTAMPTZ(3),

    CONSTRAINT "alert_deliveries_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "alert_deliveries_rule_id_dedupe_key_key" ON "alert_deliveries"("rule_id", "dedupe_key");

-- CreateIndex
CREATE INDEX "alert_deliveries_rule_id_created_at_idx" ON "alert_deliveries"("rule_id", "created_at" DESC);

-- CreateIndex
CREATE INDEX "alert_deliveries_scan_id_idx" ON "alert_deliveries"("scan_id");

-- AddForeignKey
ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_rule_id_fkey" FOREIGN KEY ("rule_id") REFERENCES "alert_rules"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- Hand-written (see prisma/migrations/README.md)
-- ---------------------------------------------------------------------------

-- Nothing wrote alert rules before this step, but a hand-inserted row must
-- not block the constraints below. Webhook rules get a fresh secret built
-- from two gen_random_uuid() values (CSPRNG-backed), as 43 base64url
-- characters; email targets are lower-cased like users.email.
UPDATE "alert_rules"
SET "webhook_secret" = translate(
        rtrim(
            encode(
                decode(
                    replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''),
                    'hex'
                ),
                'base64'
            ),
            '='
        ),
        '+/',
        '-_'
    )
WHERE "channel" = 'WEBHOOK' AND "webhook_secret" IS NULL;

UPDATE "alert_rules" SET "target" = lower("target") WHERE "channel" = 'EMAIL';

-- A webhook is signed with its own 32-byte secret (43 base64url characters);
-- an email rule has none.
ALTER TABLE "alert_rules" ADD CONSTRAINT "alert_rules_webhook_secret_check"
    CHECK (
        ("channel" = 'WEBHOOK' AND "webhook_secret" IS NOT NULL AND "webhook_secret" ~ '^[A-Za-z0-9_-]{43}$')
        OR ("channel" <> 'WEBHOOK' AND "webhook_secret" IS NULL)
    );

-- Webhooks are https only (the payload is signed, but not encrypted), and
-- email targets are a lower-case address.
ALTER TABLE "alert_rules" ADD CONSTRAINT "alert_rules_target_format_check"
    CHECK (
        ("channel" = 'WEBHOOK' AND "target" ~ '^https://[^\s]+$')
        OR ("channel" = 'EMAIL' AND "target" ~ '^[^@\s]+@[^@\s]+$' AND "target" = lower("target"))
    );

ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_dedupe_key_check"
    CHECK (char_length("dedupe_key") >= 1);

ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_attempts_check"
    CHECK ("attempts" BETWEEN 1 AND 10);

-- sent_at is set exactly when the delivery succeeded, and a sent delivery
-- carries no error.
ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_sent_at_check"
    CHECK (
        ("status" = 'SENT' AND "sent_at" IS NOT NULL AND "error" IS NULL)
        OR ("status" <> 'SENT' AND "sent_at" IS NULL)
    );

-- A failed delivery always says why (a short, fixed reason; never a body).
ALTER TABLE "alert_deliveries" ADD CONSTRAINT "alert_deliveries_failed_error_check"
    CHECK ("status" <> 'FAILED' OR "error" IS NOT NULL);
