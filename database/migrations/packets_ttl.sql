-- Per-packet IP TTL (IPv4 TTL / IPv6 hop limit), SMALLINT because the
-- wire value is 8 bits and NULL marks rows written before the column.
--
-- ONLINE RUNBOOK (packet ingestion stays live):
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
--        -f database/migrations/packets_ttl.sql
--
-- NOTES:
--   - ADD COLUMN without a default is metadata-only on the partitioned
--     parent and every partition: no rewrite, no long lock.
--   - Idempotent: safe to re-run.
--   - The analyzer detects the column once at startup and keeps writing
--     the 6-field format until the column is present.

ALTER TABLE packets ADD COLUMN IF NOT EXISTS ttl SMALLINT;
