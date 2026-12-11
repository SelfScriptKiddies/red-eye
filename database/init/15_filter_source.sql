-- URL-sourced filters: a tag_name row of template_type 'url' is a
-- container. Its patterns live in child rows (source_parent_id set) that
-- carry the same name, so every revision of the feed tags under one name
-- and hits of older revisions stay visible. The child rows are what the
-- analyzers evaluate; the container itself never matches.
--
-- Every statement is idempotent and metadata-only. The online twin is
-- database/migrations/filter_source.sql.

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
