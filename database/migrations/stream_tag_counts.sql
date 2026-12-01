-- ONLINE MIGRATION: per-stream tag counts with direction, plus the
-- global per-tag match counter (WP5/WP6 of the game-release plan).
--
-- stream_tag grows from a bare (stream_id, tag_name) list into a counter
-- row: count (triggers accumulated per flush), first_packet_id (the
-- earliest packet that matched, the "jump to first flag" anchor),
-- last_seen (latest match timestamp), in_count/out_count (direction
-- split for "flag came from the service" arrows in the UI).
--
-- tag_match_counter is the same tally per tag NAME across all streams,
-- split by direction, for the match counter in the traffic analyzer.
--
-- Can run on a LIVE database (ingest up, game running):
--   * ADD COLUMN with a constant DEFAULT in PG 11+ is metadata only:
--     no table rewrite, concurrent INSERT/UPDATE proceed.
--   * CREATE TABLE without constraints touching existing rows: no lock
--     beyond the momentary ACCESS EXCLUSIVE on the new table itself.
--
-- Idempotent: safe to re-run (IF NOT EXISTS everywhere).
--
-- The traffic-analyzer batch flusher writes both tables in the same
-- flush step as the stream_tag rows (see batch_flusher.rs step 5);
-- rows written before this migration ran keep count = 0 semantics.

ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS first_packet_id BIGINT;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS last_seen BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS in_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS out_count BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS tag_match_counter (
    tag_name TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('in','out')),
    count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tag_name, direction)
);
