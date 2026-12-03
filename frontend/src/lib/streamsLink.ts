import { isValidPattern } from './textSearch';

// Agent links: an operator copies a Red Eye selection as a URL an MCP
// agent consumes with get_selected_streams (?streams=1,2,3).

export const MAX_AGENT_LINK_IDS = 25;

export function parseStreamsParam(param: string | null | undefined): number[] {
    if (!param) return [];
    return param
        .split(',')
        .map(s => parseInt(s.trim()))
        .filter(n => Number.isFinite(n) && n > 0);
}

export function buildAgentLink(origin: string, ids: number[]): { url: string; truncated: boolean } {
    const capped = ids.slice(0, MAX_AGENT_LINK_IDS);
    return {
        url: `${origin}/packets?streams=${capped.join(',')}`,
        truncated: ids.length > MAX_AGENT_LINK_IDS,
    };
}

// Parameters of the one canonical link form: /packets?service=&streams=&
// tag=&q=&from=&to=&packet= (canonical order, absent ones omitted).
export interface PacketsParams {
    service?: string;
    streams?: number[];
    tag?: string;
    q?: string;
    from?: number;
    to?: number;
    packet?: number;
}

export function buildPacketsUrl(origin: string, p: PacketsParams): string {
    const parts: string[] = [];
    const push = (key: string, raw: string) => parts.push(`${key}=${encodeURIComponent(raw)}`);
    if (p.service !== undefined) push('service', p.service);
    if (p.streams !== undefined && p.streams.length > 0) {
        // Comma is legal in a query and the canonical form keeps it
        // literal (streams=7,8), unlike the rest of the value.
        const encoded = encodeURIComponent(p.streams.join(',')).replace(/%2C/g, ',');
        parts.push(`streams=${encoded}`);
    }
    if (p.tag !== undefined) push('tag', p.tag);
    if (p.q !== undefined) push('q', p.q);
    if (p.from !== undefined) push('from', String(p.from));
    if (p.to !== undefined) push('to', String(p.to));
    if (p.packet !== undefined) push('packet', String(p.packet));
    const query = parts.join('&');
    return query.length > 0 ? `${origin}/packets?${query}` : `${origin}/packets`;
}

export function parsePacketsUrl(search: string): PacketsParams {
    const qs = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
    const p: PacketsParams = {};
    const text = (key: string): string | undefined => {
        const v = qs.get(key);
        return v !== null && v !== '' ? v : undefined;
    };
    const unix = (key: string): number | undefined => {
        const v = qs.get(key);
        if (v === null) return undefined;
        const n = Number(v);
        return Number.isFinite(n) && Number.isInteger(n) ? n : undefined;
    };
    const service = text('service');
    if (service !== undefined) p.service = service;
    const streams = parseStreamsParam(qs.get('streams'));
    if (streams.length > 0) p.streams = streams;
    const tag = text('tag');
    if (tag !== undefined) p.tag = tag;
    const q = text('q');
    // A pattern outside the search bounds is dropped, not reported: the
    // link loads unsearched instead of erroring.
    if (q !== undefined && isValidPattern(q)) p.q = q;
    const from = unix('from');
    if (from !== undefined) p.from = from;
    const to = unix('to');
    if (to !== undefined) p.to = to;
    const packet = unix('packet');
    if (packet !== undefined) p.packet = packet;
    return p;
}

export interface ResolvedRoute {
    serviceIds: string[];
    tagIds: string[];
    startTime: number | null;
    endTime: number | null;
    streamIds: number[];
    packetId: number | null;
    q: string | null;
    notice: string;
}

// A parameter is an id when it matches one exactly, else a name matched
// case-insensitively; a name selects every id sharing it. Anything else is
// reported in `notice` and the page loads unfiltered.
function resolveNamed(
    value: string,
    entries: { id: number | string; name: string }[],
): { ids: string[]; known: boolean } {
    const byId = entries.find(e => String(e.id) === value);
    if (byId) return { ids: [String(byId.id)], known: true };
    const lower = value.toLowerCase();
    const byName = entries.filter(e => e.name.toLowerCase() === lower);
    if (byName.length > 0) return { ids: byName.map(e => String(e.id)), known: true };
    return { ids: [], known: false };
}

export function resolveRoute(
    params: PacketsParams,
    services: { id: number | string; name: string }[],
    tags: { id: number | string; name: string }[],
): ResolvedRoute {
    const notices: string[] = [];
    let serviceIds: string[] = [];
    if (params.service) {
        const r = resolveNamed(params.service, services);
        if (r.known) serviceIds = r.ids;
        else notices.push(`сервис «${params.service}» не найден`);
    }
    let tagIds: string[] = [];
    if (params.tag) {
        const r = resolveNamed(params.tag, tags);
        if (r.known) tagIds = r.ids;
        else notices.push(`тег «${params.tag}» не найден`);
    }
    const int = (v?: number): number | null =>
        v !== undefined && Number.isFinite(v) && Number.isInteger(v) ? v : null;
    return {
        serviceIds,
        tagIds,
        startTime: int(params.from),
        endTime: int(params.to),
        streamIds: params.streams ?? [],
        packetId: int(params.packet),
        q: params.q ?? null,
        notice: notices.join('; '),
    };
}

export function writePacketsUrl(p: PacketsParams): void {
    history.replaceState(null, '', buildPacketsUrl('', p));
}

// Share is the single link button: MCP-canonical URL plus a note when the
// selection was capped. The active search pattern travels as q.
export function buildShareLink(
    origin: string,
    ids: number[],
    range?: { from: number; to: number },
    q?: string,
): { url: string; note: string } {
    const capped = ids.slice(0, MAX_AGENT_LINK_IDS);
    const url = buildPacketsUrl(origin, {
        streams: capped,
        q,
        from: range?.from,
        to: range?.to,
    });
    return {
        url,
        note: ids.length > MAX_AGENT_LINK_IDS ? `Обрезано до ${MAX_AGENT_LINK_IDS} стримов` : '',
    };
}
