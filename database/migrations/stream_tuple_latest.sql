-- Apply before starting the new analyzer, without an enclosing transaction.
-- Existing rows keep NULL for TCP handshakes the analyzer never recorded.
ALTER TABLE stream
    ADD COLUMN IF NOT EXISTS tcp_syn_inbound BIGINT,
    ADD COLUMN IF NOT EXISTS tcp_syn_outbound BIGINT;

-- Both open and closed generations participate in latest-stream lookup.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_stream_tuple_latest
    ON stream(src_ip, src_port, dst_ip, dst_port, protocol, agent_id, id DESC);
