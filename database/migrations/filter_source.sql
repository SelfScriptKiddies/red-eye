-- Online twin of database/init/15_filter_source.sql, for a database
-- created before URL-sourced filters existed. Safe while backend,
-- analyzer and agents run:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f database/migrations/filter_source.sql

ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_url TEXT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_interval_secs INT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_auth_user TEXT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_auth_password TEXT;
-- pending | ok | stale
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_status TEXT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_version BIGINT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_generated_at TIMESTAMPTZ;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_last_ok_at TIMESTAMPTZ;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_last_attempt_at TIMESTAMPTZ;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_last_error TEXT;
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_pattern_count INT;

-- Deleting the container deletes its patterns with it.
ALTER TABLE tag_name ADD COLUMN IF NOT EXISTS source_parent_id BIGINT
    REFERENCES tag_name(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_tag_name_source_parent
    ON tag_name(source_parent_id) WHERE source_parent_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tag_name_source_url
    ON tag_name(source_url) WHERE source_url IS NOT NULL;
