-- Per-stream tag list, maintained INCREMENTALLY by the traffic-analyzer
-- batch flusher (INSERT ... ON CONFLICT DO NOTHING in the same flush cycle).
-- Replaces the streams_list_view materialized view: the streams list reads
-- stream LEFT JOIN aggregated stream_tag and never recomputes the
-- tag x packets join over history (the old REFRESH froze the UI on
-- statement_timeout at game volumes).
--
-- tag_name values are the same tag_name.name strings the matview produced
-- (the analyzer's filter pattern names), so UI semantics don't change.
-- No FK to stream on purpose, mirroring the tag table: stream rows are
-- never deleted mid-game, and an FK would couple the hot flush path to
-- stream row locks.
CREATE TABLE IF NOT EXISTS stream_tag (
    stream_id BIGINT NOT NULL,
    tag_name TEXT NOT NULL,
    PRIMARY KEY (stream_id, tag_name)
);

-- Per-stream trigger counters with direction (migrations/stream_tag_counts.sql):
-- written incrementally by the batch flusher in the same upsert as the row.
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS first_packet_id BIGINT;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS last_seen BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS in_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE stream_tag ADD COLUMN IF NOT EXISTS out_count BIGINT NOT NULL DEFAULT 0;

-- Same tally per tag name across all streams, split by direction.
CREATE TABLE IF NOT EXISTS tag_match_counter (
    tag_name TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('in','out')),
    count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tag_name, direction)
);
