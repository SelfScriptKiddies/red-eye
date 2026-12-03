-- ASCII text search: payload_ascii() plus a trigram expression index over
-- the partitioned packets table (fresh deployments get both from
-- database/init/14_search_text.sql).
--
-- The parent-level CREATE INDEX recurses into every existing partition
-- under a SHARE lock: it is built once by the role's ledger, on a fresh
-- or otherwise small database, where the brief block is harmless.
--
-- ON A LONG-LIVED DATABASE: build the index per partition with
-- CREATE INDEX CONCURRENTLY off-line (between games, ingestion stopped),
-- then create it on the parent, which picks the built partition indexes
-- up without another full scan.
--
-- ONLINE RUNBOOK (fresh/small database only):
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
--        -f database/migrations/search_text_index.sql
--
-- Idempotent: safe to re-run. If the function body changes after the
-- index was built, REINDEX the partitions, or the stale indexed text
-- keeps serving old payloads.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE OR REPLACE FUNCTION payload_ascii(b bytea) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS
$$ SELECT regexp_replace(convert_from(decode(replace(encode(b, 'escape'), '\000', ' '), 'escape'), 'LATIN1'), '[^\x20-\x7e]+', ' ', 'g') $$;

CREATE INDEX IF NOT EXISTS packets_payload_ascii_trgm ON packets
    USING gin (payload_ascii(packet_data) gin_trgm_ops);
