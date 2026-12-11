import "./StreamCard.css"
import { memo } from 'react';
import moment from 'moment';
import { StreamSign } from "../StreamSign"
import { formatBytes, retentionBadge } from '../../lib/favoriteRetention';
import { buildPacketsUrl } from '../../lib/streamsLink';
import { tagLabel } from './tagLabel';

interface StreamCardProps {
    streamObj: any;
    selected?: boolean;
    onStreamClick: (_id: any, _event?: any) => void;
    onFavoriteToggle: (_id: any, _isFavorite: boolean) => void;
    onIpFilter?: (_ip: string) => void;
    onIpBan?: (_ip: string) => void;
    onCopyLink?: (_url: string) => void;
    tagColors?: Record<string, number>;
    flagTagNames?: string[];
}

export const StreamCard = memo(function StreamCard({ streamObj, selected, onStreamClick, onFavoriteToggle, onIpFilter, onIpBan, onCopyLink, tagColors = {}, flagTagNames }: StreamCardProps) {
    let containsFlag = streamObj.tags.includes("flag") || streamObj.tags.includes("Flag");
    const isFavorite = !!streamObj.favorite;
    const badge = retentionBadge(isFavorite, streamObj.retention_state, streamObj.archive_error);
    const segmentIndex = Number(streamObj.segment_index ?? 1);
    const continuationOf = streamObj.continuation_of ?? null;
    const serviceName = typeof streamObj.service_name === 'string' && streamObj.service_name.trim().length > 0
        ? streamObj.service_name
        : null;
    const clickHandler = (event) => {
        let e = event.target;
        while(!e.dataset.streamid)
        {
            e = e.parentElement;
        }
        onStreamClick(e.dataset.streamid, event);
    }

    const handleFavoriteClick = (event) => {
        event.stopPropagation();
        onFavoriteToggle(streamObj.id, isFavorite);
    }

    const jumpToSegment = (event, segmentId: number) => {
        event.stopPropagation();
        onStreamClick(String(segmentId), event);
    }
    
    const getTagColor = (tagName) => {
        const hue = tagColors[tagName];
        if (hue !== undefined) {
            return `hsl(${hue}, 100%, 65%)`; // Lighter version (65% instead of 50%)
        }
        return 'hsl(330, 100%, 65%)'; // Default pink color if not found
    };
    
    const getPacketWord = (count) => {
        const num = count || 0;
        const lastDigit = num % 10;
        const lastTwoDigits = num % 100;
        
        // 11-14 всегда "пакетов"
        if (lastTwoDigits >= 11 && lastTwoDigits <= 14) {
            return 'пакетов';
        }
        
        // 1, 21, 31, ... -> "пакет"
        if (lastDigit === 1) {
            return 'пакет';
        }
        
        // 2, 3, 4, 22, 23, 24, ... -> "пакета"
        if (lastDigit >= 2 && lastDigit <= 4) {
            return 'пакета';
        }
        
        // 5, 6, 7, 8, 9, 0, 25, 26, ... -> "пакетов"
        return 'пакетов';
    };
    
    return (
        <div className={`stream-card d-flex jc-sb${selected ? ' stream-card--selected' : ''}`} onClick={clickHandler} data-streamid={streamObj.id}>
            <div className="row">
                <button 
                    className={`favorite-btn ${isFavorite ? 'favorite-btn--active' : ''}`}
                    aria-label={isFavorite ? 'Remove from favorites' : 'Add to favorites'}
                    onClick={handleFavoriteClick}
                >
                    <svg width="18" height="18" viewBox="0 0 24 24" fill={isFavorite ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinejoin="round">
                        <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>
                    </svg>
                </button>
                {onCopyLink && (
                    <button
                        className="stream-link-btn"
                        title="Скопировать ссылку на стрим"
                        onClick={(e) => {
                            e.stopPropagation();
                            onCopyLink(buildPacketsUrl(window.location.origin, { streams: [streamObj.id] }));
                        }}
                    >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                            <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
                        </svg>
                    </button>
                )}
                <p>
                    <StreamSign incoming={streamObj.incoming} containsFlag={containsFlag} />
                    {(() => {
                        // Counts come from the backend tag_stats; the
                        // fallback keeps rendering bare tag names.
                        const stats: { name: string; count?: number; direction?: string; first_packet_id?: number | null }[] =
                            Array.isArray(streamObj.tag_stats) && streamObj.tag_stats.length > 0
                                ? streamObj.tag_stats.map((s: any) => ({
                                      name: String(s.name),
                                      count: typeof s.count === 'number' ? s.count : undefined,
                                      direction: typeof s.direction === 'string' ? s.direction : undefined,
                                      first_packet_id: s.first_packet_id ?? null,
                                  }))
                                : (streamObj.tags ?? []).map((t: string) => ({ name: t, count: 1 }));
                        return stats.map((stat) => {
                            const tagColor = getTagColor(stat.name);
                            const glow = {
                                color: 'white',
                                textShadow: `0 0 5px ${tagColor}, 0 0 5px ${tagColor}, 0 0 5px ${tagColor}`
                            };
                            const direction = flagTagNames?.includes(stat.name) ? stat.direction : undefined;
                            const badge = direction ? (
                                <span className={`tag-direction-${direction}`}>{direction}</span>
                            ) : null;
                            if (stat.first_packet_id != null) {
                                return (
                                    <a
                                        key={stat.name}
                                        className="tag noselect stream-tag-link"
                                        href={buildPacketsUrl(window.location.origin, {
                                            streams: [streamObj.id],
                                            packet: Number(stat.first_packet_id),
                                        })}
                                    >
                                        <span style={glow}>{tagLabel(stat.name, stat.count)}</span>
                                        {badge}
                                    </a>
                                );
                            }
                            return (
                                <span key={stat.name} className="tag noselect" style={glow}>
                                    {tagLabel(stat.name, stat.count)}
                                    {badge}
                                </span>
                            );
                        });
                    })()}
                </p>
            </div>
            <div className="info-block column">
                {(serviceName || streamObj.dst_ip) && (
                    <span className="stream-ip-group">
                        {serviceName && (
                            <span className="stream-service" title={`Сервис: ${serviceName}`}>{serviceName}</span>
                        )}
                        {streamObj.dst_ip && (
                            <span className="stream-ip" onClick={(e) => { e.stopPropagation(); onIpFilter?.(streamObj.dst_ip); }}
                                title={`Фильтр по IP`}>
                                {streamObj.dst_ip}
                            </span>
                        )}
                        {onIpBan && streamObj.dst_ip && (
                            <button className="ip-ban-btn" onClick={(e) => { e.stopPropagation(); onIpBan(streamObj.dst_ip); }}
                                title={`Забанить ${streamObj.dst_ip}`}>✕</button>
                        )}
                    </span>
                )}
                <span className="stream-time">{moment.unix(streamObj.first_packet_time).format("HH:mm:ss")}-{moment.unix(streamObj.last_packet_time).format("HH:mm:ss")}</span>
                <span className="stream-meta-row">
                    {streamObj.l7_protocol && streamObj.l7_protocol !== 'unknown' && (
                        <span className={`protocol-badge protocol-${streamObj.l7_protocol}`}>
                            {streamObj.l7_protocol === 'http1' ? 'HTTP' : streamObj.l7_protocol.toUpperCase()}
                        </span>
                    )}
                    <span className="stream-packet-count">{streamObj.packet_count || 0} {getPacketWord(streamObj.packet_count)}</span>
                    {isFavorite && Number(streamObj.retention_bytes ?? 0) > 0 && (
                        <span className="retention-size" title="Сохранено байт полезной нагрузки (оценка)">
                            {formatBytes(streamObj.retention_bytes)}
                        </span>
                    )}
                    {segmentIndex > 1 && (
                        <span className="retention-segment" title="Номер сегмента после ротации по лимиту размера">
                            сегмент {segmentIndex}
                        </span>
                    )}
                    {continuationOf != null && (
                        <button
                            className="retention-continuation"
                            onClick={(e) => jumpToSegment(e, Number(continuationOf))}
                            title={`Предыдущий сегмент #${continuationOf}`}
                        >
                            ← #{continuationOf}
                        </button>
                    )}
                    {Number(streamObj.next_segment_id ?? 0) > 0 && (
                        <button
                            className="retention-continuation"
                            onClick={(e) => jumpToSegment(e, Number(streamObj.next_segment_id))}
                            title={`Продолжение #${streamObj.next_segment_id}`}
                        >
                            #{streamObj.next_segment_id} &gt;
                        </button>
                    )}
                    {badge && (
                        <span className={`retention-badge retention-badge--${badge.tone}`} title={`Состояние хранения: ${streamObj.retention_state ?? 'live'}`}>
                            {badge.label}
                        </span>
                    )}
                </span>
            </div>
        </div>
    );
});
