import { useCallback, CSSProperties } from "react";
import './PacketsPage.css'
import { useState, useEffect, useRef, useMemo } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { List as VirtualList, useListRef } from 'react-window';
import { StreamCard } from '../../components/StreamCard'
import { ServiceCard } from '../../components/ServiceCard'
import { PacketCard } from '../../components/PacketCard';
import { DiffView } from '../../components/DiffView';

import { TimelineBar } from '../../components/TimelineBar/TimelineBar';
import { NotImplemented } from '../../components/NotImplemented';
import { apiFetch, copyText, setStreamFavorite, FavoriteCapacityError } from '../../lib/api';
import { formatBytes } from '../../lib/favoriteRetention';
import { shq, pyStr } from '../../lib/exportEscaping';
import { parsePacketsUrl, resolveRoute, writePacketsUrl, buildShareLink, PacketsParams } from '../../lib/streamsLink';
import { TextSearchBox } from './TextSearchBox';
import { useStreams } from '../../lib/useStreams';
import { usePackets } from '../../lib/usePackets';
import { useRealtimeUpdates } from '../../lib/useRealtimeUpdates';
import { useStableRowHeight } from '../../lib/useStableRowHeight';
import { useRedEye } from '../../context/RedEyeContext';
import { parseUaDrilldown } from '../../lib/userAgents';


// Row component for virtual stream list
interface StreamRowProps {
    streams: any[];
    selectedStreamIds: number[];
    handleStreamClick: (_id: number) => void;
    handleFavoriteToggle: (_id: number, _fav: boolean) => void;
    addHeaderFilter: (_name: string, _value: string) => void;
    onCopyLink: (_url: string) => void;
    tagColors: Record<string, number>;
    flagTagNames: string[];
}

// Stream src/dst ips come CIDR-styled from the API ("10.0.0.1/32"); the
// ban endpoint (and the agent's nftables) wants a bare address.
const stripCidr = (ip?: unknown): string => String(ip ?? '').replace(/\/\d+$/, '');

// index/style/ariaAttributes are injected by react-window at render time;
// they must NOT be part of the rowProps object the library type-checks, so
// they are declared optional here.
function StreamRow({ index = 0, style, streams, selectedStreamIds, handleStreamClick, handleFavoriteToggle, addHeaderFilter, onCopyLink, tagColors, flagTagNames }: StreamRowProps & { index?: number; style?: CSSProperties; ariaAttributes?: object }) {
    const stream = streams[index];
    if (!stream) return null;
    return (
        <div style={style} className="stream-row">
            <StreamCard
                streamObj={stream}
                selected={selectedStreamIds.includes(stream.id)}
                onStreamClick={handleStreamClick}
                onFavoriteToggle={handleFavoriteToggle}
                onIpFilter={(ip: string) => addHeaderFilter('_ip', ip)}
                onIpBan={async (ip: string) => {
                    const bare = stripCidr(ip);
                    if (!confirm(`Забанить IP ${bare} на всех агентах?`)) return;
                    try {
                        const response = await fetch('/api/protect/ip-ban', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ agent_id: '_all', ip: bare, ban: true })
                        });
                        if (!response.ok) {
                            alert(`Не удалось забанить ${bare}: ${await response.text()}`);
                            return;
                        }
                        const result = await response.json().catch(() => null);
                        if (result && typeof result.agents === 'number' && result.agents === 0) {
                            alert(`IP ${bare} отправлен, но онлайн-агентов нет — бан нигде не применился.`);
                        }
                    } catch (e) {
                        alert(`Не удалось забанить ${bare}: ${e}`);
                    }
                }}
                tagColors={tagColors}
                onCopyLink={onCopyLink}
                flagTagNames={flagTagNames}
            />
        </div>
    );
}

// Row component for virtual packet list
interface PacketRowProps {
    packets: any[];
    streamsArray: any[];
    isMultiSelect: boolean;
    selectedStreamL7: string | null;
    diffLeft: any | null;
    addHeaderFilter: (_name: string, _value: string, _exclude?: boolean) => void;
    onHeaderExclude: (_name: string, _value: string) => void;
    onQuickBlock: (_pattern: string) => void;
    onDiffSelect: (_p: any) => void;
    highlightPacketId: number | null;
    onCopyLink: (_url: string) => void;
}

// Stable per-packet row identity: heights and effects are keyed by it, not
// by array index (see useStableRowHeight).
const packetRowKey = (packet: any): string => `${packet._stream_id ?? packet.stream_id}:${packet.id}`;

const PacketRow = ({ index = 0, style, packets, streamsArray, isMultiSelect, selectedStreamL7, diffLeft, addHeaderFilter, onHeaderExclude, onQuickBlock, onDiffSelect, highlightPacketId, onCopyLink }: PacketRowProps & { index?: number; style?: CSSProperties; ariaAttributes?: object }) => {
    const packet = packets[index];
    if (!packet) return null;
    const rowKey = packetRowKey(packet);
    return (
        <div style={style} data-row-key={rowKey}>
            <PacketCard
                key={rowKey}
                {...packet}
                stream={streamsArray.find((s: any) => s.id === (packet._stream_id ?? packet.stream_id))}
                showStreamId={isMultiSelect}
                isHttp={selectedStreamL7 === 'http1'}
                isGrpc={selectedStreamL7 === 'grpc'}
                onHeaderSearch={addHeaderFilter}
                onHeaderExclude={onHeaderExclude}
                diffSelected={diffLeft?.id === packet.id}
                onDiffSelect={onDiffSelect}
                onQuickBlock={onQuickBlock}
                highlighted={highlightPacketId != null && packet.id === highlightPacketId}
                onCopyLink={onCopyLink}
            />
        </div>
    );
};

export function PacketsPage() {
    const [servicesArray, setServices] = useState([]);
    const [tagsArray, setTags] = useState([]);
    const [tagColors, setTagColors] = useState({});
    const [servicesLoaded, setServicesLoaded] = useState(false);
    const [tagsLoaded, setTagsLoaded] = useState(false);
    // Set once each catalog answer arrived, empty or not: a stand without
    // filters has an empty tag catalog, and the route boot must not wait.
    const [catalogsArrived, setCatalogsArrived] = useState({ services: false, tags: false });
    const [usedTags, setUsedTags] = useState([]);
    const [usedServices, setUsedServices] = useState([]);
    const [filterMode, setFilterMode] = useState<'and' | 'or'>('and');
    const [startTime, setStartTime] = useState<number | null>(null);
    const [endTime, setEndTime] = useState<number | null>(null);
    const timelineClearRef = useRef<(() => void) | null>(null);
    // Packet anchor + resolution notice from the /packets?... link.
    const [highlightPacketId, setHighlightPacketId] = useState<number | null>(null);
    const [routeNotice, setRouteNotice] = useState('');
    // Text search: the pattern restored from the URL (q) and the pattern
    // the user last ran (kept in the URL mirror across other rewrites).
    const [routeQuery, setRouteQuery] = useState<string | null>(null);
    const [activeSearchQ, setActiveSearchQ] = useState<string | null>(null);
    const [searchResetToken, setSearchResetToken] = useState(0);
    const [headerFilters, setHeaderFilters] = useState<{name: string, value: string, exclude?: boolean}[]>([]);
    // Drill-down scope from the URL (User-Agent drawer): every header
    // search runs against one service (and optionally one agent) with
    // exact value comparison until Reset clears it.
    const [scopedFilter, setScopedFilter] = useState<{ serviceId: number; agentId?: string } | null>(null);
    const [headerSearchResults, setHeaderSearchResults] = useState<{stream_ids: number[], total: number} | null>(null);
    const [headerExcludeIds, setHeaderExcludeIds] = useState<Set<number>>(new Set());
    const [, setHeaderSearching] = useState(false);
    const [diffLeft, setDiffLeft] = useState<any | null>(null);
    const [diffRight, setDiffRight] = useState<any | null>(null);
    const [diffOpen, setDiffOpen] = useState(false);
    const [shareCopied, setShareCopied] = useState(false);
    const [shareNote, setShareNote] = useState('');
    const [exportMenuOpen, setExportMenuOpen] = useState(false);
    const [streamInfoOpen, setStreamInfoOpen] = useState(false);
    const [showFavoritesOnly, setShowFavoritesOnly] = useState(false);
    // Live toggle (default OFF): packets refresh in 5s batches + the streams
    // list gently catches up while the user is at its top. OFF freezes the
    // views; whatever piles up is counted on the Update button.
    const [liveEnabled, setLiveEnabled] = useState(false);

    const queryClient = useQueryClient();

    // Получаем состояние RedEye из контекста
    const { isActive: isRedEyeActive } = useRedEye();

    // Live composes with the existing RedEye gate.
    const live = liveEnabled && !isRedEyeActive;

    const streamTags = useMemo(() => filterMode === 'and' ? usedTags : [], [filterMode, usedTags]);
    const streamServices = useMemo(() => filterMode === 'and' ? usedServices : [], [filterMode, usedServices]);

    const {
        streams: streamsArray,
        newStreamsCount,
        scrollToken,
        isLoadingMore,
        hasMoreStreams,
        updateStream,
        clearStreams,
        loadMore,
        acceptNew,
        onActivity,
    } = useStreams({
        tags: streamTags,
        services: streamServices,
        startTime,
        endTime,
        // Server-side favorites filter (SQL predicate + keyset pagination
        // over ALL matching streams), not a client-side page filter.
        favoritesOnly: showFavoritesOnly,
        // Always enabled: the first page must load with Live OFF too, and the
        // freeze keeps background refetches from touching the visible list —
        // pending ids land on the Update badge instead. Live only switches
        // on the 5s apply-batches and the in-place count refresh.
        enabled: true,
        // Live OFF freezes the visible list solid: WS deltas and background
        // refetches only grow the Update badge, nothing ticks in place.
        live,
    });

    const {
        packetData,
        selectedStreamIds,
        isMultiSelect,
        selectedStreamL7,
        mergeOverride,
        shouldMerge,
        mergedPackets,
        setMergeOverride,
        handleStreamClick,
        loadMultipleStreams,
    } = usePackets(streamsArray, servicesArray);

    // Live OFF keeps the WS subscription alive: it only feeds the freeze
    // counter (new-streams badge on Update) and in-place count patches —
    // the frozen list itself is never touched. Streams list refetches are
    // what Live toggles, so nothing auto-applies until the user hits Update.
    useRealtimeUpdates(!isRedEyeActive, onActivity, selectedStreamIds);

    // The URL mirrors the page state: rebuilt from the current selections
    // on every timeline change so reload and Share restore the same view.
    const writeRouteUrl = (overrides?: Partial<PacketsParams>) => {
        const serviceNames = usedServices
            .map((id: string) => servicesArray.find((s: any) => String(s.id) === id)?.name)
            .filter((n): n is string => !!n);
        const service = serviceNames.length > 0 && serviceNames.every(n => n === serviceNames[0])
            ? serviceNames[0] : undefined;
        const tagNames = usedTags
            .map((id: string) => tagsArray.find((t: any) => String(t.id) === id)?.name)
            .filter((n): n is string => !!n);
        const tag = tagNames.length > 0 && tagNames.every(n => n === tagNames[0])
            ? tagNames[0] : undefined;
        writePacketsUrl({
            service,
            tag,
            q: activeSearchQ ?? undefined,
            streams: selectedStreamIds.length > 0 ? selectedStreamIds : undefined,
            from: startTime ?? undefined,
            to: endTime ?? undefined,
            ...overrides,
        });
    };

    const clearTimeSelection = () => {
        setStartTime(null); setEndTime(null); timelineClearRef.current?.();
        writeRouteUrl({ from: undefined, to: undefined });
    };

    // One-shot manual refresh: apply the pending «N новых», pull newest
    // streams + currently visible packets.
    const handleManualUpdate = useCallback(() => {
        acceptNew();
        queryClient.invalidateQueries({ queryKey: ['streams'] });
        selectedStreamIds.forEach(id => queryClient.invalidateQueries({ queryKey: ['packets', id] }));
        if (selectedStreamIds.length > 0) loadMultipleStreams(selectedStreamIds);
    }, [queryClient, acceptNew, selectedStreamIds, loadMultipleStreams]);

    const getServices = async () => {
        if (servicesLoaded) return;
        setServicesLoaded(true);
        try {
            const data = await apiFetch<any[]>("/api/service");
            if (data) setServices(Object.values(data));
        } finally {
            setCatalogsArrived(prev => ({ ...prev, services: true }));
        }
    };
    const getTags = async () => {
        if (tagsLoaded) return;
        setTagsLoaded(true);
        try {
            const data = await apiFetch<any[]>("/api/tag/names");
            if (data) {
                const tagsData = Object.values(data) as any[];
                setTags(tagsData as any);
                const colorMap = {};
                tagsData.forEach((tag: any) => {
                    colorMap[tag.name] = tag.color;
                });
                setTagColors(colorMap);
            }
        } finally {
            setCatalogsArrived(prev => ({ ...prev, tags: true }));
        }
    };

    // Initial service/tag load. The route application is a separate effect
    // (below, after runHeaderSearch): resolveRoute maps service/tag names
    // to ids through the catalogs, so it waits until both have arrived.
    useEffect(() => {
        if (isRedEyeActive) return;
        if (!servicesLoaded) getServices();
        if (!tagsLoaded) getTags();
    }, [isRedEyeActive, servicesLoaded, tagsLoaded]);

    // When header search is active, load matching streams individually
    const [headerFilteredStreams, setHeaderFilteredStreams] = useState<any[]>([]);

    useEffect(() => {
        if (!headerSearchResults || headerSearchResults.stream_ids.length === 0) {
            setHeaderFilteredStreams([]);
            return;
        }
        const ids = new Set(headerSearchResults.stream_ids);
        const found = streamsArray.filter((s: any) => ids.has(s.id));
        if (found.length > 0) {
            setHeaderFilteredStreams(found);
        } else {
            apiFetch<any[]>(`/api/stream?limit=200&offset=0`)
                .then(data => {
                    if (data) {
                        const all = Object.values(data) as any[];
                        const matched = all.filter((s: any) => ids.has(s.id));
                        setHeaderFilteredStreams(matched);
                    }
                })
                .catch(() => setHeaderFilteredStreams([]));
        }
    }, [headerSearchResults]);

    // Combined filtering: the header-search results (when active) form the
    // base list INSTEAD of the server-filtered one, so the tag/service
    // selection must be re-applied client-side on top of it — otherwise
    // toggling a tag while a header search is open silently does nothing
    // (the "reset doesn't reset" bug). In 'and' mode every selected tag
    // name AND service must match; in 'or' mode any of them. Favorites
    // filtering is server-side (favoritesOnly above), never client-side.
    const filteredStreams = useMemo(() => {
        let streams = headerSearchResults ? headerFilteredStreams : streamsArray;
        if (headerExcludeIds.size > 0) {
            streams = streams.filter((s: any) => !headerExcludeIds.has(s.id));
        }
        const hasTagServiceFilters = usedTags.length > 0 || usedServices.length > 0;
        if (hasTagServiceFilters && (filterMode === 'or' || headerSearchResults)) {
            // usedTags contains tag IDs (strings), s.tags contains tag names — convert IDs to names
            const selectedTagNames = usedTags.map((id: string) => {
                const tag = tagsArray.find((t: any) => String(t.id) === id);
                return tag?.name;
            }).filter(Boolean);
            streams = streams.filter((s: any) => {
                const matchesTag = selectedTagNames.length > 0 && s.tags?.some((t: string) => selectedTagNames.includes(t));
                const matchesService = usedServices.length > 0 && usedServices.includes(String(s.service_id));
                return filterMode === 'or'
                    ? (matchesTag || matchesService)
                    : (matchesTag || selectedTagNames.length === 0) && (matchesService || usedServices.length === 0);
            });
        }
        return streams;
    }, [headerSearchResults, headerFilteredStreams, streamsArray, headerExcludeIds, filterMode, usedTags, usedServices, tagsArray]);

    // Stable callbacks so memoized rowProps (below) don't churn on every render.
    // `scope` overrides the current drill-down scope (boot passes the URL
    // scope synchronously, before the state update lands).
    const runHeaderSearch = useCallback(async (filters: {name: string, value: string, exclude?: boolean}[], scope?: { serviceId: number; agentId?: string } | null) => {
        setHeaderSearching(true);
        const effectiveScope = scope !== undefined ? scope : scopedFilter;
        try {
            const includeFilters = filters.filter(f => !f.exclude);
            const excludeFilters = filters.filter(f => f.exclude);

            let includeResult = null;
            if (includeFilters.length > 0) {
                const qp = new URLSearchParams();
                if (effectiveScope) {
                    qp.set('service_id', String(effectiveScope.serviceId));
                    if (effectiveScope.agentId) qp.set('agent_id', effectiveScope.agentId);
                    qp.set('match_mode', 'exact');
                }
                const suffix = qp.toString();
                includeResult = await fetch(`/api/http/search/multi${suffix ? `?${suffix}` : ''}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(includeFilters.map(f => ({ name: f.name, value: f.value }))),
                }).then(r => r.json());
            }
            setHeaderSearchResults(includeResult);

            if (excludeFilters.length > 0) {
                const excludeResult = await fetch('/api/http/search/multi', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(excludeFilters.map(f => ({ name: f.name, value: f.value }))),
                }).then(r => r.json());
                setHeaderExcludeIds(new Set(excludeResult?.stream_ids ?? []));
            } else {
                setHeaderExcludeIds(new Set());
            }
        } catch {
            setHeaderSearchResults(null);
            setHeaderExcludeIds(new Set());
        }
        setHeaderSearching(false);
    }, [scopedFilter]);

    const addHeaderFilter = useCallback((name: string, value: string, exclude: boolean = false) => {
        setHeaderFilters(prev => {
            const exists = prev.some(f => f.name === name && f.value === value && f.exclude === exclude);
            if (exists) return prev;
            const updated = [...prev, { name, value, exclude }];
            runHeaderSearch(updated);
            return updated;
        });
    }, [runHeaderSearch]);

    // One-shot boot from the /packets?... URL: waits for the services and
    // tags catalogs, then applies the resolved selections.
    const pageBootRef = useRef(false);
    useEffect(() => {
        if (isRedEyeActive || pageBootRef.current) return;
        if (!catalogsArrived.services || !catalogsArrived.tags) return;
        pageBootRef.current = true;

        // User-Agent drill-down from the Settings drawer: the complete
        // filter state travels in the URL, so reload and sharing
        // restore the scoped exact search.
        const drilldown = parseUaDrilldown(window.location.search);
        if (drilldown) {
            const scope = { serviceId: drilldown.serviceId, agentId: drilldown.agentId };
            setScopedFilter(scope);
            const filters = [{ name: drilldown.name, value: drilldown.value }];
            setHeaderFilters(filters);
            runHeaderSearch(filters, scope);
        }

        const route = resolveRoute(parsePacketsUrl(window.location.search), servicesArray, tagsArray);
        if (route.serviceIds.length > 0) setUsedServices(route.serviceIds);
        if (route.tagIds.length > 0) setUsedTags(route.tagIds);
        if (route.startTime != null && route.endTime != null) {
            setStartTime(route.startTime);
            setEndTime(route.endTime);
        }
        if (route.packetId != null) setHighlightPacketId(route.packetId);
        setRouteNotice(route.notice);
        if (route.q) setRouteQuery(route.q);
        const ids = route.streamIds;
        if (ids.length === 1) {
            setTimeout(() => handleStreamClick(ids[0]), 500);
        } else if (ids.length > 1) {
            setTimeout(() => loadMultipleStreams(ids), 500);
        }
    }, [isRedEyeActive, servicesArray, tagsArray, catalogsArrived, runHeaderSearch, handleStreamClick, loadMultipleStreams]);

    // Search narrows to the service filter only when one is active;
    // usedServices holds id strings (ServiceCard emits data-service=id).
    const searchServiceId = useMemo(() => {
        if (usedServices.length !== 1) return null;
        const id = Number(usedServices[0]);
        return Number.isInteger(id) && id > 0 ? id : null;
    }, [usedServices]);

    // A run rewrites the URL (history.replace) with q so the search is
    // shareable; clearing the results leaves the last q in place.
    const handleSearchChange = (q: string | null) => {
        setActiveSearchQ(q);
        if (q !== null) writeRouteUrl({ q });
    };

    const removeHeaderFilter = (index: number) => {
        const updated = headerFilters.filter((_, i) => i !== index);
        setHeaderFilters(updated);
        if (updated.length > 0) {
            runHeaderSearch(updated);
        } else {
            setHeaderSearchResults(null);
            setHeaderExcludeIds(new Set());
        }
    };

    /** Server-confirmed star/unstar for one stream: the local snapshot is
     * updated ONLY from the server response, and a capacity rejection is
     * surfaced instead of silently leaving a stale star. */
    const handleFavoriteToggle = useCallback(async (streamId, currentFavorite) => {
        try {
            const state = await setStreamFavorite(streamId, !currentFavorite);
            updateStream(streamId, (s: any) => ({
                ...s,
                favorite: state.favorite,
                favorite_revision: state.favorite_revision,
                retention_state: state.retention_state,
                retention_bytes: state.retention_bytes,
            }));
        } catch (error) {
            if (error instanceof FavoriteCapacityError) {
                alert(
                    `Стрим #${streamId} НЕ взят в избранное: недостаточно ёмкости хранилища ` +
                    `(зарезервировано ${formatBytes(error.reservedBytes)} из ${formatBytes(error.maxTotalBytes)}). ` +
                    `Гарантия хранения не создана.`
                );
            } else {
                alert(`Не удалось обновить избранное для стрима #${streamId}: ${error}`);
            }
        }
    }, [updateStream]);

    /** Bulk unstar: each stream is confirmed by the server; unstarred rows
     * keep their saved content until bounded cleanup finishes, which the
     * retention badge shows. */
    const bulkUnstarSelected = useCallback(async () => {
        const targets = selectedStreamIds.filter(id => {
            const s = streamsArray.find((st: any) => st.id === id);
            return s?.favorite;
        });
        if (targets.length === 0) return;
        if (!confirm(`Снять избранное с ${targets.length} стримов? Сохранённые копии будут удалены фоном.`)) return;
        for (const id of targets) {
            try {
                const state = await setStreamFavorite(id, false);
                updateStream(id, (s: any) => ({
                    ...s,
                    favorite: state.favorite,
                    favorite_revision: state.favorite_revision,
                    retention_state: state.retention_state,
                }));
            } catch (error) {
                alert(`Не удалось снять избранное со стрима #${id}: ${error}`);
            }
        }
    }, [selectedStreamIds, streamsArray, updateStream]);

    // Infinite scroll callback for virtual stream list
    const handleStreamsRowsRendered = useCallback(
        (visibleRows: { startIndex: number; stopIndex: number }) => {
            if (visibleRows.stopIndex >= filteredStreams.length - 3 && hasMoreStreams && !isLoadingMore) {
                loadMore();
            }
        },
        [filteredStreams.length, hasMoreStreams, isLoadingMore, loadMore]
    );

    // Stable rowProps so react-window rows (and the React.memo'd cards) don't
    // re-render on unrelated parent updates.
    const copyCardLink = useCallback((url: string) => copyText(url), []);
    const flagTagNames = useMemo(
        () => tagsArray.filter((t: any) => t.action === 'flag').map((t: any) => String(t.name)),
        [tagsArray]
    );
    const streamRowProps = useMemo(() => ({
        streams: filteredStreams,
        selectedStreamIds,
        handleStreamClick,
        handleFavoriteToggle,
        addHeaderFilter,
        onCopyLink: copyCardLink,
        tagColors,
        flagTagNames,
    }), [filteredStreams, selectedStreamIds, handleStreamClick, handleFavoriteToggle, addHeaderFilter, copyCardLink, tagColors, flagTagNames]);

    // Stabilized packet-card callbacks. Previously these were inline arrows
    // inside PacketRow — new identities every render broke memo(PacketCard),
    // so every mounted card re-rendered (and re-ran its async loads) on any
    // parent update.
    const onHeaderExclude = useCallback((name: string, value: string) => {
        addHeaderFilter(name, value, true);
    }, [addHeaderFilter]);

    const onQuickBlock = useCallback(async (pattern: string) => {
        if (!confirm(`Заблокировать паттерн "${pattern.slice(0, 50)}"?`)) return;
        const isHex = /^[0-9a-f]+$/i.test(pattern) && pattern.length % 2 === 0 && pattern.length > 2;
        try {
            const response = await fetch('/api/tag/names', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name: `block-${pattern.slice(0, 20)}`,
                    color: 0,
                    template_type: isHex ? 'bsubstr' : 'substr',
                    template: pattern,
                    direction: 'both',
                    action: 'block',
                    enabled: true,
                    service_targets_global: true,
                    agent_targets_global: true,
                    service_ids: [],
                    agent_ids: []
                })
            });
            if (!response.ok) {
                alert(`Не удалось создать блокирующий фильтр: ${await response.text()}`);
            }
        } catch (e) {
            alert(`Не удалось создать блокирующий фильтр: ${e}`);
        }
    }, []);

    const onDiffSelect = useCallback((pkt: any) => {
        if (!diffLeft) {
            setDiffLeft(pkt);
        } else if (diffLeft.id === pkt.id) {
            setDiffLeft(null);
        } else {
            setDiffRight(pkt);
            setDiffOpen(true);
        }
    }, [diffLeft]);

    const packetRowProps = useMemo(() => ({
        packets: mergedPackets,
        streamsArray,
        isMultiSelect,
        selectedStreamL7,
        diffLeft,
        addHeaderFilter,
        onHeaderExclude,
        onQuickBlock,
        onDiffSelect,
        highlightPacketId,
        onCopyLink: copyCardLink,
    }), [mergedPackets, streamsArray, isMultiSelect, selectedStreamL7, diffLeft, addHeaderFilter, onHeaderExclude, onQuickBlock, onDiffSelect, highlightPacketId, copyCardLink]);

    // Packet cards expand on click, so their height is variable. A fixed rowHeight
    // makes an expanded card overlap the rows below it — measure each row instead.
    // Heights are cached by stable packet identity (stream_id:packet_id), not by
    // array index: switching streams or re-merging must not leak the previous
    // list's heights onto new cards (they rendered wrong and jumped).
    const packetRowHeight = useStableRowHeight({ defaultRowHeight: 120, items: mergedPackets, getKey: packetRowKey });

    // Streams list imperative handle: scroll to top when the user accepts
    // the «N новых» plaque (the frozen snapshot is replaced by the fresh
    // page — without this the viewport would stay where the user scrolled).
    const streamsListRef = useListRef();
    const lastScrollTokenRef = useRef(scrollToken);
    useEffect(() => {
        if (scrollToken === lastScrollTokenRef.current) return;
        lastScrollTokenRef.current = scrollToken;
        if (scrollToken === 0) return;
        streamsListRef.current?.scrollToRow({ index: 0, align: 'start', behavior: 'auto' });
    }, [scrollToken, streamsListRef]);

    // ---- Live follow (batched) ----
    // One batch every 5s: reload the selected streams' packets (scrolling to
    // the newest row only when the user is already near the bottom) and
    // gently apply accumulated new streams when the list is at its top —
    // instead of reacting to every WS activity flush.
    const packetsListRef = useListRef();
    useEffect(() => {
        if (!liveEnabled || selectedStreamIds.length === 0) return;
        const timer = setInterval(() => {
            loadMultipleStreams(selectedStreamIds);
            const streamsEl = streamsListRef.current?.element;
            if (streamsEl && streamsEl.scrollTop < 40) {
                acceptNew(false);
            }
        }, 5000);
        return () => clearInterval(timer);
    }, [liveEnabled, selectedStreamIds, loadMultipleStreams, acceptNew, streamsListRef]);

    const lastPacketCountRef = useRef(0);
    useEffect(() => {
        const grew = mergedPackets.length > lastPacketCountRef.current;
        lastPacketCountRef.current = mergedPackets.length;
        if (!liveEnabled || !grew || mergedPackets.length === 0) return;
        // Follow the tail only when the user is already near the bottom —
        // jumping to the newest row while someone reads an old packet is
        // exactly the jerkiness live mode must not have.
        const el = packetsListRef.current?.element;
        if (el && el.scrollHeight - el.scrollTop - el.clientHeight > 80) return;
        packetsListRef.current?.scrollToRow({ index: mergedPackets.length - 1, align: 'end', behavior: 'auto' });
    }, [mergedPackets.length, liveEnabled, packetsListRef]);

    // Packet anchor from a /packets?packet= link: center on the row once
    // its batch is merged, then clear the highlight after the 3 s fade.
    useEffect(() => {
        if (highlightPacketId == null) return;
        const idx = mergedPackets.findIndex((p: any) => p.id === highlightPacketId);
        if (idx === -1) return;
        packetsListRef.current?.scrollToRow({ index: idx, align: 'center', behavior: 'auto' });
        const timer = setTimeout(() => setHighlightPacketId(null), 3000);
        return () => clearTimeout(timer);
    }, [highlightPacketId, mergedPackets, packetsListRef]);

    // Share: copy the MCP-canonical link (?streams=) + auto-favorite all
    // selected (server-confirmed, no optimistic stars; per-stream capacity
    // failures are reported).
    const shareStream = async () => {
        if (selectedStreamIds.length === 0) return;
        const { url, note } = buildShareLink(
            window.location.origin,
            selectedStreamIds,
            startTime != null && endTime != null ? { from: startTime, to: endTime } : undefined,
            activeSearchQ ?? undefined,
        );
        copyText(url);
        setShareNote(note);
        const rejected: string[] = [];
        for (const id of selectedStreamIds) {
            const stream = streamsArray.find((s: any) => s.id === id);
            if (stream && !stream.favorite) {
                try {
                    const state = await setStreamFavorite(id, true);
                    updateStream(id, (s: any) => ({
                        ...s,
                        favorite: state.favorite,
                        favorite_revision: state.favorite_revision,
                        retention_state: state.retention_state,
                        retention_bytes: state.retention_bytes,
                    }));
                } catch (error) {
                    rejected.push(
                        error instanceof FavoriteCapacityError
                            ? `#${id} (ёмкость исчерпана)`
                            : `#${id} (ошибка)`
                    );
                }
            }
        }
        if (rejected.length > 0) {
            alert(
                `Ссылка скопирована, но гарантия хранения не создана для: ${rejected.join(', ')}. ` +
                `Ёмкость можно увеличить в Настройках.`
            );
        }
        setShareCopied(true);
        setTimeout(() => { setShareCopied(false); setShareNote(''); }, 2000);
    };

    // Export generators
    // Stream src/dst ips come CIDR-styled from the API; stripCidr lives at
    // module level (shared with the IP-ban handler).
    const servicePortFor = (streamId: number): number | undefined => {
        const st = streamsArray.find((s: any) => s.id === streamId);
        const svc = servicesArray.find((s: any) => s.id === st?.service_id);
        return svc?.port;
    };

    const exportPwntools = (): string => {
        if (!packetData || packetData.length === 0) return '';
        const lines = [`from pwn import *\n`];

        if (isMultiSelect) {
            // Create a remote per stream
            for (const sid of selectedStreamIds) {
                const st = streamsArray.find((s: any) => s.id === sid);
                const port = servicePortFor(sid);
                const portArg = port !== undefined ? String(port) : "'PORT'";
                lines.push(`r_${sid} = remote('TARGET_IP', ${portArg})  # ${st?.service_name ?? `stream #${sid}`}: ${stripCidr(st?.src_ip)} -> ${stripCidr(st?.dst_ip)}`);
            }
            lines.push('');
            for (const pkt of packetData) {
                const sid = pkt._stream_id ?? pkt.stream_id;
                const varName = `r_${sid}`;
                const raw = atob(pkt.packet_data);
                const pyBytes = Array.from(raw).map((c: string) => {
                    const code = c.charCodeAt(0);
                    if (code >= 0x20 && code <= 0x7e && c !== '\\' && c !== "'") return c;
                    return `\\x${code.toString(16).padStart(2, '0')}`;
                }).join('');
                if (pkt.direction === 'dest') {
                    lines.push(`${varName}.send(b'${pyBytes}')`);
                } else {
                    lines.push(`${varName}.recv(${raw.length})  # ${raw.length} bytes`);
                }
            }
        } else {
            const sid = selectedStreamIds[0];
            const st = streamsArray.find((s: any) => s.id === sid);
            const port = servicePortFor(sid);
            const portArg = port !== undefined ? String(port) : "'PORT'";
            lines.push(`r = remote('TARGET_IP', ${portArg})  # ${st?.service_name ?? ''}: ${stripCidr(st?.src_ip)} -> ${stripCidr(st?.dst_ip)}\n`);
            for (const pkt of packetData) {
                const raw = atob(pkt.packet_data);
                const pyBytes = Array.from(raw).map((c: string) => {
                    const code = c.charCodeAt(0);
                    if (code >= 0x20 && code <= 0x7e && c !== '\\' && c !== "'") return c;
                    return `\\x${code.toString(16).padStart(2, '0')}`;
                }).join('');
                if (pkt.direction === 'dest') {
                    lines.push(`r.send(b'${pyBytes}')`);
                } else {
                    lines.push(`r.recv(${raw.length})  # ${raw.length} bytes`);
                }
            }
            lines.push(`\nr.interactive()`);
        }
        return lines.join('\n');
    };

    const exportRequests = (): string => {
        if (!packetData || packetData.length === 0) return '';
        const port = servicePortFor(selectedStreamIds[0]);
        const basePort = port !== undefined ? String(port) : 'PORT';
        const lines = [`import requests\n`, `s = requests.Session()`, `BASE = 'http://TARGET_IP:${basePort}'\n`];
        let reqIdx = 0;
        for (const pkt of mergedPackets) {
            if (pkt.direction !== 'dest') continue;
            const text = atob(pkt.packet_data);
            const methodMatch = text.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/);
            if (!methodMatch) continue;
            const [, method, path] = methodMatch;
            const headerSection = text.split('\r\n\r\n')[0];
            const headerLines = headerSection.split('\r\n').slice(1);
            const body = text.split('\r\n\r\n').slice(1).join('\r\n\r\n');

            const headerEntries: string[] = [];
            const cookieEntries: string[] = [];
            for (const line of headerLines) {
                const idx = line.indexOf(':');
                if (idx <= 0) continue;
                const name = line.slice(0, idx).trim();
                const value = line.slice(idx + 1).trim();
                if (['Host', 'Content-Length', 'Connection'].includes(name)) continue;
                if (name.toLowerCase() === 'cookie') {
                    const cookies = value.split(';').map(c => c.trim()).filter(c => c.includes('='));
                    for (const cookie of cookies) {
                        const [k, ...v] = cookie.split('=');
                        cookieEntries.push(`    ${pyStr(k.trim())}: ${pyStr(v.join('='))}`);
                    }
                } else {
                    headerEntries.push(`    ${pyStr(name)}: ${pyStr(value)}`);
                }
            }

            const suffix = reqIdx > 0 ? `_${reqIdx}` : '';
            if (headerEntries.length > 0) {
                lines.push(`headers${suffix} = {\n${headerEntries.join(',\n')}\n}`);
            }
            if (cookieEntries.length > 0) {
                lines.push(`cookies${suffix} = {\n${cookieEntries.join(',\n')}\n}`);
            }

            // path is attacker-controlled (request line of a captured packet):
            // it must land in the snippet as an escaped Python literal, never
            // interpolated raw into the f-string.
            let call = `resp = s.${method.toLowerCase()}(BASE + ${pyStr(path)}`;
            if (headerEntries.length > 0) call += `, headers=headers${suffix}`;
            if (cookieEntries.length > 0) call += `, cookies=cookies${suffix}`;
            if (body && method !== 'GET') call += `, data=${pyStr(body)}`;
            call += ')';
            lines.push(call);
            lines.push(`print(resp.status_code, resp.text[:200])\n`);
            reqIdx++;
        }
        return lines.join('\n');
    };

    const exportCurl = (): string => {
        if (!packetData || packetData.length === 0) return '';
        const curlPort = servicePortFor(selectedStreamIds[0]);
        const curlPortStr = curlPort !== undefined ? String(curlPort) : 'PORT';
        const lines = ['#!/bin/bash\n'];
        for (const pkt of mergedPackets) {
            if (pkt.direction !== 'dest') continue;
            const text = atob(pkt.packet_data);
            const methodMatch = text.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/);
            if (!methodMatch) continue;
            const [, method, path] = methodMatch;
            const headerSection = text.split('\r\n\r\n')[0];
            const headerLines = headerSection.split('\r\n').slice(1);
            const body = text.split('\r\n\r\n').slice(1).join('\r\n\r\n');

            // URL, headers and body all contain attacker-controlled packet
            // data — every interpolation goes through shq() so a payload like
            // `'; rm -rf /; '` or `$(reboot)` stays literal shell text.
            const parts = [`curl -s -X ${method} ${shq(`http://TARGET_IP:${curlPortStr}${path}`)}`];
            for (const line of headerLines) {
                const idx = line.indexOf(':');
                if (idx > 0) {
                    const name = line.slice(0, idx).trim();
                    if (!['Host', 'Content-Length', 'Connection'].includes(name)) {
                        parts.push(`  -H ${shq(line.trim())}`);
                    }
                }
            }
            if (body && method !== 'GET') {
                parts.push(`  -d ${shq(body)}`);
            }
            lines.push(parts.join(' \\\n'));
            lines.push('echo\n');
        }
        return lines.join('\n');
    };

    const handleTagClick = (e) => {
        const tagName = e.target.dataset.service;
        const isAlt = e.altKey;
        setUsedTags(prev => {
            if (prev.includes(tagName)) {
                const next = prev.filter(t => t !== tagName);
                if (next.length === 0) setFilterMode('and');
                return next;
            }
            if (prev.length === 0 && usedServices.length === 0) {
                setFilterMode(isAlt ? 'or' : 'and');
            }
            return [...prev, tagName];
        });
    };
    const handleServiceClick = (e) => {
        const serviceName = e.target.dataset.service;
        const isAlt = e.altKey;
        setUsedServices(prev => {
            if (prev.includes(serviceName)) {
                const next = prev.filter(s => s !== serviceName);
                if (next.length === 0 && usedTags.length === 0) setFilterMode('and');
                return next;
            }
            if (prev.length === 0 && usedTags.length === 0) {
                setFilterMode(isAlt ? 'or' : 'and');
            }
            return [...prev, serviceName];
        });
    };

    return (
        <div className="packetsPage">
            <div className="filterTape">
                <div className="filter-buttons-row">
                    <button
                      className={`filter-action-btn ${showFavoritesOnly ? 'filter-action-btn--active' : ''}`}
                      onClick={() => setShowFavoritesOnly(prev => !prev)}
                    >
                      ★ Избранные
                    </button>
                    <button className="filter-action-btn" onClick={() => {
                        // Full reset: filters, favorites, time range AND the
                        // header/path search — leaving the latter behind made
                        // the button look broken ("reset doesn't reset").
                        clearStreams();
                        setUsedTags([]); setUsedServices([]); setFilterMode('and'); setShowFavoritesOnly(false);
                        clearTimeSelection();
                        setHeaderFilters([]); setHeaderSearchResults(null); setHeaderExcludeIds(new Set());
                        setScopedFilter(null);
                        setRouteNotice('');
                        setRouteQuery(null); setActiveSearchQ(null);
                        // The token remounts the search box: draft, results
                        // and the armed window all go with it.
                        setSearchResetToken(t => t + 1);
                        // clearTimeSelection writes the URL from the pre-reset
                        // selections, so the reset itself rewrites it clean.
                        writePacketsUrl({});
                    }}>
                        Сброс
                    </button>
                </div>
                {(usedTags.length > 0 || usedServices.length > 0) && (
                    <div className={`filter-mode-badge ${filterMode === 'or' ? 'filter-mode-or' : 'filter-mode-and'}`}>
                        {filterMode === 'or' ? 'OR' : 'AND'}
                    </div>
                )}
                <div className={`tag-filter d-inline-block${filterMode === 'or' ? ' filter-or-mode' : ''}`}>
                    {tagsArray.map((service) => {
                        return < ServiceCard key={service.id} service={service} onTagClick={handleTagClick}/>
                    })}
                    </div>
                <div className={`service-filter d-inline-block${filterMode === 'or' ? ' filter-or-mode' : ''}`}>
                    {servicesArray.map((service) => {
                        return < ServiceCard key={service.id} service={service} onTagClick={handleServiceClick}/>
                    })}
                </div>
            </div>
            {routeNotice && (
                <div className="route-notice">{routeNotice}</div>
            )}
            <div className="streams-wrapper">
                <TimelineBar
                    onSelect={(start, end) => {
                        const s = Math.floor(start);
                        const e = Math.ceil(end);
                        setStartTime(s); setEndTime(e);
                        writeRouteUrl({ from: s, to: e });
                    }}
                    onClear={clearTimeSelection}
                    clearRef={timelineClearRef}
                    initialRange={startTime != null && endTime != null ? { start: startTime, end: endTime } : null}
                />
                {/* Live controls: between the histogram and the streams list.
                    Live = batched auto-follow; Update applies what piled up
                    while Live was off (badge shows how much). */}
                <div className="packets-live-strip">
                    <button
                        className={`merge-toggle-btn ${liveEnabled ? 'active' : ''}`}
                        onClick={() => setLiveEnabled(prev => !prev)}
                        title={liveEnabled ? 'Автообновление включено: стримы и пакеты обновляются пачками' : 'Автообновление выключено — нажмите Update, чтобы применить накопленное'}
                    >
                        {liveEnabled ? '● Live' : '○ Live'}
                    </button>
                    <button className="toolbar-btn" onClick={handleManualUpdate} title="Обновить вручную (применить накопленное)">
                        ⟳ Update
                        {!liveEnabled && newStreamsCount > 0 && (
                            <span className="live-strip-badge">{newStreamsCount}</span>
                        )}
                    </button>
                </div>
                {/* Text search: armed by the button or Enter only; a run
                    lands in the URL as q through history.replace. */}
                <TextSearchBox
                    key={searchResetToken}
                    serviceId={searchServiceId}
                    startSec={startTime}
                    endSec={endTime}
                    initialQuery={routeQuery ?? undefined}
                    onSearchChange={handleSearchChange}
                />
                {/* Filter indicator — above scroll area */}
                {(usedTags.length > 0 || usedServices.length > 0 || headerFilters.length > 0 || startTime != null || showFavoritesOnly) && (
                    <div className="filter-indicator">
                        <span>Фильтр активен</span>
                        {startTime != null && (
                            <div style={{ color: 'var(--re-text-secondary)', fontSize: '11px', marginTop: '4px' }}>
                                {new Date(startTime * 1000).toLocaleTimeString()} — {new Date(endTime! * 1000).toLocaleTimeString()}
                                <button onClick={clearTimeSelection} style={{ background: 'none', border: 'none', color: 'var(--re-text-muted)', cursor: 'pointer', marginLeft: '6px', fontSize: '11px', padding: '0' }}>✕</button>
                            </div>
                        )}
                        {headerFilters.length > 0 && (
                            <div className="filter-indicator-chips">
                                {headerFilters.map((f, i) => (
                                    <span key={i} className="filter-indicator-chip" style={f.exclude ? { borderColor: 'var(--re-text-dim)' } : undefined}>
                                        {f.exclude ? '⊘ ' : ''}{f.name}: {f.value.length > 25 ? f.value.slice(0, 25) + '...' : f.value}
                                        <button onClick={() => removeHeaderFilter(i)}>✕</button>
                                    </span>
                                ))}
                            </div>
                        )}
                        {headerFilters.length > 0 && scopedFilter && (
                            <div className="filter-indicator-chips">
                                <span className="filter-indicator-chip">
                                    сервис #{scopedFilter.serviceId}{scopedFilter.agentId ? ` (${scopedFilter.agentId})` : ''} точное совпадение
                                    <button onClick={() => setScopedFilter(null)}>x</button>
                                </span>
                            </div>
                        )}
                        {headerFilters.length > 0 && (
                            <button className="filter-clear-btn" onClick={() => { setHeaderFilters([]); setHeaderSearchResults(null); setHeaderExcludeIds(new Set()); setScopedFilter(null); }}>
                                Сбросить HTTP фильтры
                            </button>
                        )}
                    </div>
                )}
                {/* No «⏸ N новых» plaque: with Live ON the 5s batch applies
                    pending streams gently (when the list is at top); with
                    Live OFF the same count lives on the Update badge. */}
                <div id="streams" className="streams">
                    {filteredStreams.length > 0 ? (
                        <VirtualList
                            rowComponent={StreamRow}
                            rowCount={filteredStreams.length}
                            rowHeight={80}
                            rowProps={streamRowProps}
                            onRowsRendered={handleStreamsRowsRendered}
                            defaultHeight={400}
                            listRef={streamsListRef}
                        />
                    ) : null}
                    {isLoadingMore && (
                        <div style={{ padding: '20px', textAlign: 'center', color: '#ccc' }}>
                            Загрузка...
                        </div>
                    )}
                    {!hasMoreStreams && filteredStreams.length > 0 && !headerSearchResults && (
                        <div style={{ padding: '20px', textAlign: 'center', color: '#888' }}>
                            Все стримы загружены
                        </div>
                    )}
                    {headerSearchResults && filteredStreams.length === 0 && (
                        <div style={{ padding: '20px', textAlign: 'center', color: '#888' }}>
                            Нет стримов по заданным фильтрам
                        </div>
                    )}
                </div>{/* streams */}
            </div>{/* streams-wrapper */}
            <div className="packetData">
                {packetData.length > 0 && (
                    <div className="packet-toolbar">
                        <div className="toolbar-left">
                            {selectedStreamIds.length === 1 && (
                                <NotImplemented label="JEV" />
                            )}
                            {selectedStreamIds.length === 1 && (
                                <NotImplemented label="SOC Triage" />
                            )}
                            <div className="stream-info-wrap">
                                <button
                                    className="toolbar-btn"
                                    onClick={() => setStreamInfoOpen(v => !v)}
                                    title="Информация о выбранных стримах (src/dst, порт сервиса)"
                                >
                                    ⓘ Info
                                </button>
                                {streamInfoOpen && (
                                    <>
                                        <div className="stream-info-backdrop" onClick={() => setStreamInfoOpen(false)} />
                                        <div className="stream-info-popover">
                                            {selectedStreamIds.map(id => {
                                                const st = streamsArray.find((s: any) => s.id === id);
                                                const svc = servicesArray.find((s: any) => s.id === st?.service_id);
                                                return (
                                                    <div key={id} className="stream-info-row">
                                                        <div className="stream-info-title">{st?.service_name ?? 'stream'} #{id} · порт {svc?.port ?? '—'}</div>
                                                        <div className="stream-info-addr">{stripCidr(st?.src_ip)} → {stripCidr(st?.dst_ip)}</div>
                                                        <div className="stream-info-meta">
                                                            {String(st?.l7_protocol ?? '')} · {st?.packet_count ?? 0} pkt
                                                        </div>
                                                    </div>
                                                );
                                            })}
                                        </div>
                                    </>
                                )}
                            </div>
                            {isMultiSelect && (
                                <span style={{ fontSize: '11px', color: 'var(--re-text-muted)', marginRight: '4px' }}>{selectedStreamIds.length} streams</span>
                            )}
                            <button
                                className={`merge-toggle-btn ${shouldMerge ? 'active' : ''}`}
                                onClick={() => setMergeOverride(shouldMerge ? false : true)}
                                title={shouldMerge ? 'Показать отдельные TCP-сегменты' : 'Склеить соседние пакеты'}
                            >
                                {shouldMerge ? 'Склейка вкл' : 'Склейка выкл'}
                            </button>
                            {mergeOverride !== null && (
                                <button className="merge-reset-btn" onClick={() => setMergeOverride(null)}>авто</button>
                            )}
                        </div>
                        <div className="toolbar-right">
                            {showFavoritesOnly && isMultiSelect && (
                                <button
                                    className="toolbar-btn"
                                    onClick={bulkUnstarSelected}
                                    title="Снять избранное со всех выбранных (сохранённые копии удаляются фоном)"
                                >
                                    ✩ Снять избранное ({selectedStreamIds.length})
                                </button>
                            )}
                            <button
                                className="toolbar-btn"
                                onClick={shareStream}
                                title="Скопировать ссылку на выбранные стримы (MCP get_selected_streams)"
                            >
                                {shareCopied ? '✓ Скопировано' : 'Share'}
                            </button>
                            {shareNote && (
                                <span style={{ fontSize: '11px', color: 'var(--re-text-secondary)', marginRight: '4px' }}>
                                    {shareNote}
                                </span>
                            )}
                            <div className="export-dropdown">
                                <button className="toolbar-btn" onClick={() => setExportMenuOpen(!exportMenuOpen)}>
                                    Export ▾
                                </button>
                                {exportMenuOpen && (
                                    <div className="export-menu">
                                        <button onClick={() => { copyText(exportPwntools()); setExportMenuOpen(false); }}>
                                            pwntools
                                        </button>
                                        {selectedStreamL7 === 'http1' && (
                                            <>
                                                <button onClick={() => { copyText(exportRequests()); setExportMenuOpen(false); }}>
                                                    requests
                                                </button>
                                                <button onClick={() => { copyText(exportCurl()); setExportMenuOpen(false); }}>
                                                    curl
                                                </button>
                                            </>
                                        )}
                                    </div>
                                )}
                            </div>
                        </div>
                    </div>
                )}
                <div className="packets-list">
                    {mergedPackets.length > 0 && (
                        <VirtualList
                            listRef={packetsListRef}
                            rowComponent={PacketRow}
                            rowCount={mergedPackets.length}
                            rowHeight={packetRowHeight}
                            rowProps={packetRowProps}
                            defaultHeight={400}
                        />
                    )}
                </div>
            </div>

            {diffOpen && diffLeft && diffRight && (
                <DiffView
                    leftData={diffLeft.packet_data}
                    rightData={diffRight.packet_data}
                    leftLabel={`Пакет #${diffLeft.id} (${diffLeft.direction === 'orig' ? 'исх' : 'вх'})`}
                    rightLabel={`Пакет #${diffRight.id} (${diffRight.direction === 'orig' ? 'исх' : 'вх'})`}
                    onClose={() => { setDiffOpen(false); setDiffLeft(null); setDiffRight(null); }}
                />
            )}
        </div>
    );
}
