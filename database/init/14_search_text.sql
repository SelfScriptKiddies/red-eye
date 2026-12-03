-- ASCII text search over packet payloads (fresh-init twin of
-- database/migrations/search_text_index.sql). payload_ascii() flattens
-- every byte outside 0x20..0x7e to a single space, so binary packets stay
-- searchable without encoding errors; the trigram expression index serves
-- ILIKE without adding a column to the hottest table.
-- The encode/escape detour is required because no Postgres encoding
-- converts a bytea that still holds a 0x00 byte.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE OR REPLACE FUNCTION payload_ascii(b bytea) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS
$$ SELECT regexp_replace(convert_from(decode(replace(encode(b, 'escape'), '\000', ' '), 'escape'), 'LATIN1'), '[^\x20-\x7e]+', ' ', 'g') $$;

CREATE INDEX IF NOT EXISTS packets_payload_ascii_trgm ON packets
    USING gin (payload_ascii(packet_data) gin_trgm_ops);
