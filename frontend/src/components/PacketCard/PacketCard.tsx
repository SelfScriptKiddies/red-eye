import { useState, useEffect, useMemo, memo } from 'react';
import { createPortal } from 'react-dom';
import { queryClient } from '../../lib/queryClient';
import { apiFetch } from '../../lib/api';
import { useHttpMessages } from '../../lib/useHttpMessages';
import { buildPacketsUrl } from '../../lib/streamsLink';
import { packetInfo, PacketInfoRow } from './packetInfo';
import './PacketCard.css';

type ViewMode = 'text' | 'hex' | 'python' | 'http' | 'grpc';

interface PacketProps {
    direction: string;
    id: number;
    packet_data: string;
    stream_id: number;
    timestamp: number;
    timestamp_microseconds?: number;
    ttl?: number | null;
    stream?: { src_ip?: string; dst_ip?: string };
    isHttp?: boolean;
    isGrpc?: boolean;
    onHeaderSearch?: (_name: string, _value: string) => void;
    onHeaderExclude?: (_name: string, _value: string) => void;
    onQuickBlock?: (_pattern: string) => void;
    onDiffSelect?: (_packet: { id: number; packet_data: string; direction: string }) => void;
    diffSelected?: boolean;
    onCopyLink?: (_url: string) => void;
    highlighted?: boolean;
    _merged_count?: number;
    _stream_id?: number;
    showStreamId?: boolean;
}

interface HttpHeader {
    name: string;
    value: string;
}

interface HttpMessageData {
    id: number;
    is_request: boolean;
    method: string | null;
    path: string | null;
    status_code: number | null;
    http_version: string | null;
    headers: HttpHeader[];
}

function copyText(text: string) {
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text);
    } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
    }
}

const base64ToBytes = (b64: string): Uint8Array => {
    const binary = atob(b64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
};

const toUtf8Preview = (bytes: Uint8Array): string => {
    try {
        return new TextDecoder().decode(bytes);
    } catch {
        return Array.from(bytes)
            .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
            .join('');
    }
};

const toHexDump = (bytes: Uint8Array): string => {
    const lines: string[] = [];
    for (let i = 0; i < bytes.length; i += 16) {
        const chunk = bytes.slice(i, i + 16);
        const hex = Array.from(chunk)
            .map((b) => b.toString(16).padStart(2, '0'))
            .join(' ');
        const ascii = Array.from(chunk)
            .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
            .join('');
        lines.push(`${i.toString(16).padStart(4, '0')}: ${hex.padEnd(16 * 3 - 1, ' ')}  ${ascii}`);
    }
    return lines.join('\n');
};

function InteractiveHexDump({ bytes, onQuickBlock }: { bytes: Uint8Array; onQuickBlock?: (_pattern: string) => void }) {
    const [hoverIdx, setHoverIdx] = useState<number | null>(null);
    const [selStart, setSelStart] = useState<number | null>(null);
    const [selEnd, setSelEnd] = useState<number | null>(null);
    const [selecting, setSelecting] = useState(false);
    const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number } | null>(null);

    const selMin = selStart !== null && selEnd !== null ? Math.min(selStart, selEnd) : null;
    const selMax = selStart !== null && selEnd !== null ? Math.max(selStart, selEnd) : null;
    const isSelected = (idx: number) => selMin !== null && selMax !== null && idx >= selMin && idx <= selMax;

    const getSelectedBytes = (): Uint8Array => {
        if (selMin === null || selMax === null) return new Uint8Array(0);
        return bytes.slice(selMin, selMax + 1);
    };

    const copyAs = (fmt: 'hex' | 'ascii' | 'python' | 'carray') => {
        const sel = getSelectedBytes();
        let text = '';
        if (fmt === 'hex') text = Array.from(sel).map(b => b.toString(16).padStart(2, '0')).join(' ');
        else if (fmt === 'ascii') text = Array.from(sel).map(b => b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.').join('');
        else if (fmt === 'python') text = `b'${Array.from(sel).map(b => `\\x${b.toString(16).padStart(2, '0')}`).join('')}'`;
        else if (fmt === 'carray') text = `{${Array.from(sel).map(b => `0x${b.toString(16).padStart(2, '0')}`).join(', ')}}`;
        copyText(text);
        setCtxMenu(null);
    };

    const handleMouseDown = (idx: number, e: React.MouseEvent) => {
        // Ignore right-click — don't reset selection
        if (e.button === 2) return;
        setSelStart(idx);
        setSelEnd(idx);
        setSelecting(true);
        setCtxMenu(null);
    };

    const handleMouseEnter = (idx: number) => {
        setHoverIdx(idx);
        if (selecting) setSelEnd(idx);
    };

    const handleContextMenu = (e: React.MouseEvent) => {
        // Always swallow the native menu — ours or nothing. Without this a
        // click with no selection fell through to the browser menu, which
        // looked like "right-click is broken".
        e.preventDefault();
        e.stopPropagation();
        // No selection yet: select the byte under the cursor (data-idx beats
        // hover state — it is deterministic) so the menu opens immediately.
        if (selMin === null || selMax === null) {
            const idxAttr = (e.target as HTMLElement).closest('[data-idx]')?.getAttribute('data-idx');
            const idx = idxAttr !== undefined && idxAttr !== null ? parseInt(idxAttr, 10) : (hoverIdx !== null ? hoverIdx : NaN);
            if (Number.isNaN(idx)) return;
            setSelStart(idx);
            setSelEnd(idx);
        }
        setCtxMenu({ x: e.clientX, y: e.clientY });
    };

    const rows: JSX.Element[] = [];
    for (let row = 0; row < bytes.length; row += 16) {
        const offset = row.toString(16).padStart(4, '0');
        const hexCells: JSX.Element[] = [];
        const asciiCells: JSX.Element[] = [];

        for (let col = 0; col < 16; col++) {
            const idx = row + col;
            if (idx < bytes.length) {
                const b = bytes[idx];
                const hover = hoverIdx === idx;
                const sel = isSelected(idx);
                const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';

                hexCells.push(
                    <span key={idx} data-idx={idx}
                        className={`hx-byte ${hover ? 'hx-hover' : ''} ${sel ? 'hx-selected' : ''}`}
                        onMouseDown={(e) => { e.preventDefault(); handleMouseDown(idx, e); }}
                        onMouseEnter={() => handleMouseEnter(idx)}
                        onContextMenu={handleContextMenu}
                    >{b.toString(16).padStart(2, '0')}</span>
                );
                asciiCells.push(
                    <span key={idx} data-idx={idx}
                        className={`hx-ascii-char ${hover ? 'hx-hover' : ''} ${sel ? 'hx-selected' : ''} ${b < 0x20 || b > 0x7e ? 'hx-nonprint' : ''}`}
                        onMouseDown={(e) => { e.preventDefault(); handleMouseDown(idx, e); }}
                        onMouseEnter={() => handleMouseEnter(idx)}
                        onContextMenu={handleContextMenu}
                    >{ch}</span>
                );
            } else {
                hexCells.push(<span key={idx} className="hx-pad">  </span>);
            }
            if (col < 15 && col === 7) {
                hexCells.push(<span key={`s${idx}`} className="hx-gap"> </span>);
            }
        }

        rows.push(
            <div key={row} className="hx-row">
                <span className="hx-offset">{offset}</span>
                <span className="hx-hex">{hexCells}</span>
                <span className="hx-ascii">{asciiCells}</span>
            </div>
        );
    }

    return (
        <div className="interactive-hexdump"
            onMouseUp={() => setSelecting(false)}
            onMouseLeave={() => { setHoverIdx(null); setSelecting(false); }}
            onContextMenu={handleContextMenu}
        >
            {rows}
            {ctxMenu && (() => {
                // Render through a portal to document.body: this card lives
                // inside a virtualized row with a CSS transform, and for
                // descendants of a transformed element position:fixed is
                // relative to THAT element, not the viewport — the menu used
                // to open hundreds of pixels away and the full-screen overlay
                // stretched the row, spawning phantom scrollbars.
                // Clamp to the viewport while at it.
                const MENU_W = 176;
                const MENU_H = 230;
                const x = Math.max(8, Math.min(ctxMenu.x, window.innerWidth - MENU_W - 8));
                const y = Math.max(8, Math.min(ctxMenu.y, window.innerHeight - MENU_H - 8));
                const n = (selMax ?? 0) - (selMin ?? 0) + 1;
                return createPortal(
                    <>
                        <div className="hx-ctx-overlay" onClick={() => setCtxMenu(null)} onContextMenu={(e) => { e.preventDefault(); setCtxMenu(null); }} />
                        <div className="hx-ctx-menu" style={{ top: y, left: x }}>
                            <div className="hx-ctx-header">{n} byte{n === 1 ? '' : 's'} selected</div>
                            <button onClick={() => copyAs('hex')}>Copy as Hex</button>
                            <button onClick={() => copyAs('ascii')}>Copy as ASCII</button>
                            <button onClick={() => copyAs('python')}>Copy as Python</button>
                            <button onClick={() => copyAs('carray')}>Copy as C array</button>
                            {onQuickBlock && (
                                <button className="hx-ctx-block" onClick={() => {
                                    const sel = getSelectedBytes();
                                    const hex = Array.from(sel).map(b => b.toString(16).padStart(2, '0')).join('');
                                    onQuickBlock(hex);
                                    setCtxMenu(null);
                                }}>Block pattern</button>
                            )}
                        </div>
                    </>,
                    document.body
                );
            })()}
        </div>
    );
}

const toPythonBytesLiteral = (bytes: Uint8Array): string => {
    const body = Array.from(bytes)
        .map((b) => `\\x${b.toString(16).padStart(2, '0')}`)
        .join('');
    return `b'${body}'`;
};

function renderHighlightedText(text: string, triggers: TagTrigger[]): (string | JSX.Element)[] {
    if (triggers.length === 0) return [text];

    // Sort by start_index
    const sorted = [...triggers].sort((a, b) => a.start_index - b.start_index);
    const parts: (string | JSX.Element)[] = [];
    let lastEnd = 0;

    for (const t of sorted) {
        if (t.start_index > lastEnd) {
            parts.push(text.slice(lastEnd, t.start_index));
        }
        if (t.start_index < text.length) {
            const end = Math.min(t.end_index, text.length);
            const hue = t.color || 330;
            parts.push(
                <span
                    key={`${t.start_index}-${t.end_index}`}
                    className="highlight-match"
                    style={{ backgroundColor: `hsla(${hue}, 100%, 50%, 0.25)`, borderBottom: `2px solid hsl(${hue}, 100%, 50%)` }}
                    title={t.name}
                >
                    {text.slice(t.start_index, end)}
                </span>
            );
            lastEnd = end;
        }
    }
    if (lastEnd < text.length) {
        parts.push(text.slice(lastEnd));
    }
    return parts;
}

function generateCurl(msg: HttpMessageData): string {
    const parts = [`curl -X ${msg.method} '<HOST>${msg.path}'`];
    for (const h of msg.headers) {
        if (!['Host', 'Content-Length', 'Connection'].includes(h.name)) {
            parts.push(`  -H '${h.name}: ${h.value}'`);
        }
    }
    return parts.join(' \\\n');
}

function generateRequests(msg: HttpMessageData): string {
    const lines = [`import requests\n`];
    const headerEntries: string[] = [];
    const cookieEntries: string[] = [];

    for (const h of msg.headers) {
        if (['Host', 'Content-Length', 'Connection'].includes(h.name)) continue;
        if (h.name.toLowerCase() === 'cookie') {
            const cookies = h.value.split(';').map(c => c.trim()).filter(c => c.includes('='));
            for (const cookie of cookies) {
                const [k, ...v] = cookie.split('=');
                cookieEntries.push(`    '${k.trim()}': '${v.join('=')}'`);
            }
        } else {
            headerEntries.push(`    '${h.name}': '${h.value}'`);
        }
    }

    if (headerEntries.length > 0) {
        lines.push(`headers = {\n${headerEntries.join(',\n')}\n}\n`);
    }
    if (cookieEntries.length > 0) {
        lines.push(`cookies = {\n${cookieEntries.join(',\n')}\n}\n`);
    }

    lines.push(`resp = requests.${(msg.method || 'GET').toLowerCase()}(`);
    lines.push(`    'http://<HOST>${msg.path}',`);
    if (headerEntries.length > 0) lines.push(`    headers=headers,`);
    if (cookieEntries.length > 0) lines.push(`    cookies=cookies,`);
    lines.push(`)`, `print(resp.status_code, resp.text[:200])`);
    return lines.join('\n');
}

interface TagTrigger {
    start_index: number;
    end_index: number;
    name: string;
    color: number;
}

export const PacketCard = memo(function PacketCard({ direction, id, packet_data, stream_id, timestamp, timestamp_microseconds, ttl, stream, isHttp, isGrpc, onHeaderSearch, onHeaderExclude, onQuickBlock, onDiffSelect, diffSelected, onCopyLink, highlighted, _merged_count, _stream_id, showStreamId }: PacketProps) {
    const [viewMode, setViewMode] = useState<ViewMode>(isGrpc ? 'grpc' : isHttp ? 'http' : 'text');
    // Render the full card by default; click still collapses. (PR #13's lazy
    // collapse-by-default showed every packet as a gray preview line until clicked.)
    const [isExpanded, setIsExpanded] = useState(true);
    const [infoOpen, setInfoOpen] = useState(false);
    const [grpcData, setGrpcData] = useState<any[] | null>(null);
    const [grpcLoading, setGrpcLoading] = useState(false);
    const [httpData, setHttpData] = useState<HttpMessageData | null>(null);
    const [httpLoading, setHttpLoading] = useState(false);
    const [triggers, setTriggers] = useState<TagTrigger[]>([]);

    // Decode once per payload — runs on every render otherwise, even collapsed.
    const bytes = useMemo(() => base64ToBytes(packet_data), [packet_data]);
    const utf8 = useMemo(() => toUtf8Preview(bytes), [bytes]);
    const formattedTime = new Date(timestamp * 1000).toLocaleTimeString();
    const infoRows: PacketInfoRow[] = useMemo(
        () => packetInfo({ timestamp, timestamp_microseconds, direction, ttl, packet_data }, stream),
        [timestamp, timestamp_microseconds, direction, ttl, packet_data, stream],
    );

    // Cached + aborted HTTP message list (shared across cards of the same stream).
    const { data: httpMessages } = useHttpMessages(isExpanded && isHttp ? stream_id : null);

    // Load triggers for highlight. Cached + deduped via react-query: every
    // card of the same stream wants the SAME per-stream tag list, and cards
    // remount as the virtualized list scrolls — a raw fetch here meant one
    // request per card per mount.
    useEffect(() => {
        if (!isExpanded) return;
        let cancelled = false;
        queryClient.fetchQuery({
            queryKey: ['streamTriggers', stream_id],
            queryFn: ({ signal }) => apiFetch<any[]>(`/api/tag/stream_id/${stream_id}`, signal),
            staleTime: 10_000,
        })
            .then((tags: any[]) => {
                if (cancelled) return;
                const mine = (tags ?? [])
                    .filter((t: any) => t.packet_id === id)
                    .map((t: any) => ({
                        start_index: t.start_index,
                        end_index: t.end_index,
                        name: t.name || '',
                        color: t.color || 0,
                    }));
                setTriggers(mine);
            })
            .catch(() => {});
        return () => { cancelled = true; };
    }, [isExpanded, id, stream_id]);

    // Match this packet's HTTP message from the (cached) list, then fetch its headers.
    useEffect(() => {
        if (!isExpanded || !isHttp || !httpMessages || httpData || httpLoading) return;
        const msg = (httpMessages as any[]).find((m: any) => m.packet_id === id);
        if (!msg) return;
        setHttpLoading(true);
        queryClient.fetchQuery({
            queryKey: ['httpHeaders', msg.id],
            queryFn: ({ signal }) => apiFetch<any>(`/api/http/headers/${msg.id}`, signal),
            staleTime: 10_000,
        })
            .then((headersObj: any) => {
                // Convert JSONB {"Name": "value"} to array
                const headersArr: HttpHeader[] = headersObj && typeof headersObj === 'object' && !Array.isArray(headersObj)
                    ? Object.entries(headersObj).map(([name, value]) => ({ name, value: String(value) }))
                    : Array.isArray(headersObj)
                        ? headersObj.map((h: any) => ({ name: h.name, value: h.value }))
                        : [];
                setHttpData({
                    id: msg.id,
                    is_request: msg.is_request,
                    method: msg.method,
                    path: msg.path,
                    status_code: msg.status_code,
                    http_version: msg.http_version,
                    headers: headersArr,
                });
            })
            .catch(() => {})
            .finally(() => setHttpLoading(false));
    }, [isExpanded, isHttp, id, httpMessages]);

    // Load gRPC data (cached per stream, shared by every card of the stream)
    useEffect(() => {
        if (!isExpanded || !isGrpc || grpcData || grpcLoading) return;
        let cancelled = false;
        setGrpcLoading(true);
        queryClient.fetchQuery({
            queryKey: ['grpcMessages', stream_id],
            queryFn: ({ signal }) => apiFetch<any[]>(`/api/grpc/stream/${stream_id}`, signal),
            staleTime: 10_000,
        })
            .then((msgs: any[]) => { if (!cancelled) setGrpcData(msgs || []); })
            .catch(() => { if (!cancelled) setGrpcData([]); })
            .finally(() => { if (!cancelled) setGrpcLoading(false); });
        return () => { cancelled = true; };
    }, [isExpanded, isGrpc, stream_id]);

    const getContent = (): string => {
        switch (viewMode) {
            case 'text':
                return utf8;
            case 'hex':
                return toHexDump(bytes);
            case 'python':
                return toPythonBytesLiteral(bytes);
            case 'http':
            case 'grpc':
                return ''; // Rendered as JSX below
        }
    };

    const copy = () => {
        let text: string;
        if (viewMode === 'http' && httpData) {
            text = generateCurl(httpData);
        } else {
            text = getContent();
        }
        copyText(text);
    };

    const renderGrpcView = () => {
        if (grpcLoading) return <div className="http-loading">Loading...</div>;
        if (!grpcData || grpcData.length === 0) return <pre className="packet-body">{utf8}</pre>;

        // Match gRPC message to this specific packet by packet_id
        const msg = grpcData.find((m: any) => m.packet_id === id)
            // Fallback: match by direction (for data without packet_id)
            || grpcData.find((m: any) => m.is_request === (direction === 'dest'));
        if (!msg) return <pre className="packet-body">{utf8}</pre>;

        let decoded: Record<string, any> = {};
        try {
            decoded = JSON.parse(msg.decoded_json || '{}');
        } catch { /* malformed decoded_json — render raw */ }

        return (
            <div className="http-parsed">
                <div className="http-status-line">
                    <span className="http-method">{msg.is_request ? 'REQUEST' : 'RESPONSE'}</span>
                    {msg.service_name && <span className="http-path"> {msg.service_name}/{msg.method_name}</span>}
                </div>
                <div className="http-headers">
                    {Object.entries(decoded).map(([key, val]) => (
                        <div key={key} className="http-header-line">
                            <span className="h-name">{key}:</span>
                            <span className="h-value">{typeof val === 'string' ? val : JSON.stringify(val)}</span>
                        </div>
                    ))}
                </div>
                {Object.keys(decoded).length === 0 && (
                    <div className="text-muted" style={{fontSize: '12px', padding: '8px 0'}}>
                        No decoded fields (raw protobuf)
                    </div>
                )}
            </div>
        );
    };

    const renderHttpView = () => {
        if (httpLoading) return <div className="http-loading">Loading...</div>;
        if (!httpData) {
            return (
                <pre className="packet-body">
                    {triggers.length > 0 ? renderHighlightedText(utf8, triggers) : utf8}
                </pre>
            );
        }

        // Tag trigger indexes point into the FULL payload; the HTTP body is
        // everything after the header block, so shift the triggers by its
        // length before highlighting (same renderer as text mode).
        const headerEnd = utf8.indexOf('\r\n\r\n');
        const bodyOffset = headerEnd === -1 ? utf8.length : headerEnd + 4;
        const bodyTriggers = triggers
            .filter((t) => t.end_index > bodyOffset)
            .map((t) => ({ ...t, start_index: Math.max(t.start_index - bodyOffset, 0), end_index: t.end_index - bodyOffset }));
        const bodyText = headerEnd === -1 ? '' : utf8.slice(bodyOffset);

        return (
            <div className="http-parsed">
                {/* Status line */}
                <div className="http-status-line">
                    {httpData.is_request ? (
                        <>
                            <span className="http-method">{httpData.method}</span>
                            {' '}
                            <span className="http-path">{httpData.path}</span>
                            {onHeaderSearch && httpData.path && (
                                <button className="header-search-btn path-search" title={`Все запросы на ${httpData.path}`}
                                    onClick={() => onHeaderSearch('_path', httpData.path!)}>
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                        <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
                                    </svg>
                                </button>
                            )}
                            {onHeaderExclude && httpData.path && (
                                <button className="header-search-btn header-exclude-btn path-search" title={`Скрыть запросы на ${httpData.path}`}
                                    onClick={() => onHeaderExclude('_path', httpData.path!)}>
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
                                        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
                                        <line x1="1" y1="1" x2="23" y2="23"/>
                                    </svg>
                                </button>
                            )}
                            {' '}
                            <span className="http-ver">HTTP/{httpData.http_version}</span>
                        </>
                    ) : (
                        <><span className="http-ver">HTTP/{httpData.http_version}</span> <span className={`http-code http-code-${Math.floor((httpData.status_code || 0) / 100)}`}>{httpData.status_code}</span></>
                    )}
                </div>

                {/* Headers */}
                <div className="http-headers">
                    {httpData.headers.flatMap((h, idx) => {
                        // Parse Cookie header into individual cookies
                        if (h.name.toLowerCase() === 'cookie' && h.value.includes('=')) {
                            const cookies = h.value.split(';').map(c => c.trim()).filter(c => c.includes('='));
                            return [
                                <div key={`cookie-label-${idx}`} className="http-header-line">
                                    <span className="h-name">Cookie:</span>
                                    <span className="h-value" style={{ color: '#666', fontSize: '11px' }}>{cookies.length} cookies</span>
                                </div>,
                                ...cookies.map((cookie, ci) => {
                                    const [cName, ...cRest] = cookie.split('=');
                                    const cValue = cRest.join('=');
                                    return (
                                        <div key={`cookie-${idx}-${ci}`} className="http-header-line cookie-line">
                                            <span className="h-name cookie-name">{cName.trim()}=</span>
                                            <span className="h-value">{cValue}</span>
                                            {onHeaderSearch && (
                                                <button className="header-search-btn" title={`Найти: cookie ${cName.trim()}`}
                                                    onClick={() => onHeaderSearch('Cookie', `${cName.trim()}=${cValue}`)}>
                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                                        <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
                                                    </svg>
                                                </button>
                                            )}
                                            {onHeaderExclude && (
                                                <button className="header-search-btn header-exclude-btn" title={`Скрыть: cookie ${cName.trim()}`}
                                                    onClick={() => onHeaderExclude('Cookie', `${cName.trim()}=${cValue}`)}>
                                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                                        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
                                                        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
                                                        <line x1="1" y1="1" x2="23" y2="23"/>
                                                    </svg>
                                                </button>
                                            )}
                                        </div>
                                    );
                                })
                            ];
                        }
                        return [(
                            <div key={idx} className="http-header-line">
                                <span className="h-name">{h.name}:</span>
                                <span className="h-value">{h.value}</span>
                                {onHeaderSearch && (
                                    <button className="header-search-btn" title={`Найти: ${h.name}: ${h.value}`}
                                        onClick={() => onHeaderSearch(h.name, h.value)}>
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                            <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
                                        </svg>
                                    </button>
                                )}
                                {onHeaderExclude && (
                                    <button className="header-search-btn header-exclude-btn" title={`Скрыть: ${h.name}: ${h.value}`}
                                        onClick={() => onHeaderExclude(h.name, h.value)}>
                                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                            <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
                                            <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
                                            <line x1="1" y1="1" x2="23" y2="23"/>
                                        </svg>
                                    </button>
                                )}
                            </div>
                        )];
                    })}
                </div>

                {/* Body separator + raw body */}
                {bodyText.length > 0 && (
                    <pre className="http-body">
                        {bodyTriggers.length > 0 ? renderHighlightedText(bodyText, bodyTriggers) : bodyText}
                    </pre>
                )}

                {/* Export buttons for requests */}
                {httpData.is_request && (
                    <div style={{ display: 'flex', gap: '4px', marginTop: '6px' }}>
                        <button className="curl-copy-btn" onClick={() => copyText(generateCurl(httpData))}>CURL</button>
                        <button className="curl-copy-btn" onClick={() => copyText(generateRequests(httpData))}>Requests</button>
                    </div>
                )}
            </div>
        );
    };

    return (
        <div className={`packet-card ${direction === 'orig' ? 'packet-orig' : 'packet-dest'}${highlighted ? ' packet-card--highlight' : ''}`}>
            <div className="packet-header" onClick={() => setIsExpanded(prev => !prev)} style={{ cursor: 'pointer' }}>
                <div className="view-mode-switcher">
                    <button
                        className={`view-mode-btn ${viewMode === 'text' ? 'active' : ''}`}
                        onClick={(e) => { e.stopPropagation(); setViewMode('text'); }}
                    >TXT</button>
                    <button
                        className={`view-mode-btn ${viewMode === 'hex' ? 'active' : ''}`}
                        onClick={(e) => { e.stopPropagation(); setViewMode('hex'); }}
                    >HEX</button>
                    <button
                        className={`view-mode-btn ${viewMode === 'python' ? 'active' : ''}`}
                        onClick={(e) => { e.stopPropagation(); setViewMode('python'); }}
                    >PY</button>
                    {isHttp && (
                        <button
                            className={`view-mode-btn ${viewMode === 'http' ? 'active' : ''}`}
                            onClick={(e) => { e.stopPropagation(); setViewMode('http'); }}
                        >HTTP</button>
                    )}
                    {isGrpc && (
                        <button
                            className={`view-mode-btn ${viewMode === 'grpc' ? 'active' : ''}`}
                            onClick={(e) => { e.stopPropagation(); setViewMode('grpc'); }}
                        >GRPC</button>
                    )}
                </div>
                <span className="packet-time">{formattedTime}</span>
                {showStreamId && _stream_id && (
                    <span style={{ fontSize: '10px', color: 'var(--re-text-dim)', fontFamily: 'var(--re-font-mono, monospace)' }}>#{_stream_id}</span>
                )}
                <button
                    className={`packet-info-toggle${infoOpen ? ' active' : ''}`}
                    onClick={(e) => { e.stopPropagation(); setInfoOpen((v) => !v); }}
                    title="Свойства пакета"
                >i</button>
                <span className={`packet-direction ${direction}`}>
                    {direction === 'orig' ? '← Исходящий' : '→ Входящий'}
                </span>
                {_merged_count && _merged_count > 1 && (
                    <span className="merged-badge">{_merged_count} пакетов</span>
                )}
                <span className="expand-indicator">{isExpanded ? '▼' : '▶'}</span>
            </div>

            {infoOpen && (
                <div className="packet-info">
                    {infoRows.map((row) => (
                        <div key={row.label} className="packet-info-row">
                            <span className="packet-info-label">{row.label}</span>
                            <span className="packet-info-value">{row.value}</span>
                        </div>
                    ))}
                </div>
            )}

            {!isExpanded && (
                <div className="packet-preview" onClick={() => setIsExpanded(true)} style={{ cursor: 'pointer' }}>
                    {utf8.slice(0, 120).replace(/[\r\n]+/g, ' ')}
                </div>
            )}

            {isExpanded && (
                <div className="packet-content">
                    {viewMode === 'grpc' ? renderGrpcView() : viewMode === 'http' ? renderHttpView() : viewMode === 'hex' ? (
                        <div className="packet-body monospace">
                            <InteractiveHexDump bytes={bytes} onQuickBlock={onQuickBlock} />
                        </div>
                    ) : (
                        <pre className={`packet-body ${viewMode === 'python' ? 'monospace' : ''}`}>
                            {viewMode === 'text' && triggers.length > 0
                                ? renderHighlightedText(utf8, triggers)
                                : getContent()
                            }
                        </pre>
                    )}
                    {viewMode !== 'http' && (
                        <div className="packet-btn-group">
                            <button className="copy-btn" onClick={copy} title="Copy to clipboard">Copy</button>
                            {onCopyLink && (
                                <button
                                    className="copy-btn packet-link-btn"
                                    onMouseDown={e => e.preventDefault()}
                                    onClick={() => onCopyLink(buildPacketsUrl(window.location.origin, { streams: [_stream_id ?? stream_id], packet: id }))}
                                    title="Скопировать ссылку на пакет"
                                >Link</button>
                            )}
                            {onDiffSelect && (
                                <button className={`diff-select-btn ${diffSelected ? 'selected' : ''}`}
                                    onClick={() => onDiffSelect({ id, packet_data, direction })}
                                    title={diffSelected ? 'Выбран для сравнения' : 'Сравнить'}>
                                    Diff
                                </button>
                            )}
                            {onQuickBlock && (
                                <button className="block-btn" onMouseDown={e => e.preventDefault()} onClick={() => {
                                    const sel = window.getSelection()?.toString();
                                    if (sel && sel.length > 0) {
                                        onQuickBlock(sel);
                                    } else {
                                        alert('Выделите текст для блокировки');
                                    }
                                }} title="Заблокировать выделенный текст">Block</button>
                            )}
                        </div>
                    )}
                </div>
            )}
        </div>
    );
});
