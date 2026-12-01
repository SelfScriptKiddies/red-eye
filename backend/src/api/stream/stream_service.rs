use crate::api::stream::stream_dto::{
    HistogramBucket, Stream, StreamListResponse, StreamResponse, TagStat, stream_direction,
    tag_direction,
};
use crate::api::stream::stream_repository::StreamRepository;
use sqlx::PgPool;

pub(crate) struct StreamService {
    stream_repository: StreamRepository,
}

/// The lateral emits each tag as json_build_object(name, count,
/// in_count, out_count, first_packet_id); the direction is derived here
/// so the wire shape stays one field.
#[derive(serde::Deserialize)]
struct RawTagStat {
    name: String,
    count: i64,
    in_count: i64,
    out_count: i64,
    first_packet_id: Option<i64>,
}

fn parse_tag_stats(value: Option<serde_json::Value>) -> Vec<TagStat> {
    value
        .and_then(|v| serde_json::from_value::<Vec<RawTagStat>>(v).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|raw| TagStat {
            name: raw.name,
            count: raw.count,
            direction: tag_direction(raw.in_count, raw.out_count),
            first_packet_id: raw.first_packet_id,
        })
        .collect()
}

impl StreamService {
    pub(crate) fn new(stream_repository: StreamRepository) -> Self {
        StreamService { stream_repository }
    }

    pub(crate) fn new_from_pgpool(pg_pool: PgPool) -> Self {
        StreamService::new(StreamRepository::new(pg_pool))
    }

    pub async fn get_stream_by_id(&self, stream_id: i64) -> Result<Stream, sqlx::Error> {
        self.stream_repository.get_packet_by_id(stream_id).await
    }

    pub async fn get_next_segment_id(&self, stream_id: i64) -> Result<Option<i64>, sqlx::Error> {
        self.stream_repository.get_next_segment_id(stream_id).await
    }

    /// Full detail payload: stream row + packets + continuation link.
    /// Read failure from saved storage surfaces as an explicit error, never
    /// as a silently incomplete stream.
    pub async fn get_stream_detail(
        &self,
        stream_id: i64,
        packet_service: &crate::api::packet::packet_service::PacketService,
    ) -> Result<StreamResponse, sqlx::Error> {
        let stream = self.get_stream_by_id(stream_id).await?;
        let next_segment_id = self.get_next_segment_id(stream_id).await?;
        Ok(stream.to_response(packet_service, next_segment_id).await)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_all_streams_with_details(
        &self,
        limit: Option<i64>,
        offset: Option<i64>,
        cursor: Option<(i64, i64)>,
        tags: Option<Vec<i64>>,
        services: Option<Vec<i64>>,
        start_time: Option<i64>,
        end_time: Option<i64>,
        favorite: Option<bool>,
    ) -> Result<Vec<StreamListResponse>, sqlx::Error> {
        let limit = limit.unwrap_or(10);
        let offset = offset.unwrap_or(0);

        let streams = self
            .stream_repository
            .get_streams_with_tags(
                limit, offset, cursor, tags, services, start_time, end_time, favorite,
            )
            .await?;

        let responses = streams
            .into_iter()
            .map(|row| StreamListResponse {
                id: row.stream_id,
                first_packet_time: row.first_time.unwrap_or(0),
                last_packet_time: row.last_time.unwrap_or(0),
                packet_count: row.packet_count as i32,
                tags: row.tags,
                service_id: row.service_id.unwrap_or(-1),
                service_name: row.service_name.unwrap_or("Unknown".to_string()),
                favorite: row.favorite,
                l7_protocol: row.l7_protocol,
                src_ip: row.src_ip.unwrap_or_default(),
                dst_ip: row.dst_ip.unwrap_or_default(),
                agent_id: row.agent_id,
                retention_state: row.retention_state,
                segment_index: row.segment_index,
                retention_bytes: row.retention_bytes,
                continuation_of: row.continuation_of,
                tag_stats: parse_tag_stats(row.tag_stats),
                direction: stream_direction(row.flag_in, row.flag_out),
            })
            .collect();

        Ok(responses)
    }

    pub async fn get_stream_histogram(
        &self,
        bucket_secs: i32,
    ) -> Result<Vec<HistogramBucket>, sqlx::Error> {
        let rows = self
            .stream_repository
            .get_stream_histogram(bucket_secs)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(timestamp, packet_count, flag_count)| HistogramBucket {
                timestamp,
                packet_count,
                flag_count,
            })
            .collect())
    }
}

/// Parse the opaque keyset cursor "last_time:id" (both i64, seconds).
/// Returns None for absent/empty; Err(()) for malformed values - the handler
/// maps that to a 400 rather than silently returning page 1 (a silently
/// reset cursor would duplicate rows the caller already has).
pub(crate) fn parse_cursor(raw: &str) -> Result<Option<(i64, i64)>, ()> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let (time_part, id_part) = raw.split_once(':').ok_or(())?;
    let last_time: i64 = time_part.trim().parse().map_err(|_| ())?;
    let id: i64 = id_part.trim().parse().map_err(|_| ())?;
    Ok(Some((last_time, id)))
}

#[cfg(test)]
mod tests {
    use super::parse_cursor;

    #[test]
    fn parses_valid_cursor() {
        assert_eq!(parse_cursor("1738222782:42"), Ok(Some((1738222782, 42))));
        assert_eq!(parse_cursor(" 0 : 7 "), Ok(Some((0, 7))));
    }

    #[test]
    fn empty_is_absent_not_malformed() {
        assert_eq!(parse_cursor(""), Ok(None));
        assert_eq!(parse_cursor("   "), Ok(None));
    }

    #[test]
    fn rejects_malformed_cursors() {
        // Missing id / time, non-numeric parts, extra segments, negatives id.
        assert!(parse_cursor("1738222782").is_err());
        assert!(parse_cursor(":42").is_err());
        assert!(parse_cursor("abc:42").is_err());
        assert!(parse_cursor("123:def").is_err());
        assert!(parse_cursor("1:2:3").is_err());
    }

    #[test]
    fn accepts_negative_values_as_i64() {
        // Defensive: COALESCE(last_packet_time,0) can produce 0; a negative
        // hand-crafted cursor is still well-formed i64 input.
        assert_eq!(parse_cursor("-5:-1"), Ok(Some((-5, -1))));
    }
}
