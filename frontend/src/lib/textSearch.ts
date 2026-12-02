// ASCII substring search against /api/search/text: the window the UI may
// ask for, the request URL, the answer shape, the arming reducer.

export const SEARCH_WINDOW_MS = 5 * 60 * 1000;
export const PATTERN_MIN = 3;
export const PATTERN_MAX = 128;

export const PATTERN_ERROR = 'паттерн 3–128 ASCII символов';
export const WINDOW_ERROR = 'окно шире 5 минут';
export const TIMEOUT_ERROR = 'поиск превысил 2 секунды';

export function isValidPattern(q: string): boolean {
    if (q.length < PATTERN_MIN || q.length > PATTERN_MAX) return false;
    for (let i = 0; i < q.length; i++) {
        const code = q.charCodeAt(i);
        if (code < 0x20 || code > 0x7e) return false;
    }
    return true;
}

export interface SearchWindow {
    start: number;
    end: number;
    clipped: boolean;
}

// The timeline selection is seconds, the wire format is milliseconds. A
// selection wider than the cap is clipped to its last five minutes.
export function resolveSearchWindow(
    fromSec: number | null,
    toSec: number | null,
    nowMs: number,
): SearchWindow {
    const endMs = toSec != null ? toSec * 1000 : nowMs;
    const fullStartMs = fromSec != null ? fromSec * 1000 : endMs - SEARCH_WINDOW_MS;
    if (endMs - fullStartMs > SEARCH_WINDOW_MS) {
        return { start: endMs - SEARCH_WINDOW_MS, end: endMs, clipped: true };
    }
    return { start: fullStartMs, end: endMs, clipped: false };
}

export interface TextSearchParams {
    q: string;
    serviceId?: number;
    start: number;
    end: number;
}

export function buildSearchUrl(p: TextSearchParams): string {
    const qs = new URLSearchParams();
    qs.set('q', p.q);
    if (p.serviceId != null) qs.set('service_id', String(p.serviceId));
    qs.set('start_time', String(p.start));
    qs.set('end_time', String(p.end));
    return `/api/search/text?${qs.toString()}`;
}

export interface TextSearchHit {
    packet_id: number;
    stream_id: number;
    service_id: number;
    service_name: string;
    timestamp: number;
    snippet: string;
}

export interface TextSearchAnswer {
    hits: number;
    items: TextSearchHit[];
    truncated: boolean;
    took_ms: number;
}

export function searchErrorText(status: number, body: unknown): string {
    const reason = typeof (body as { error?: unknown })?.error === 'string'
        ? (body as { error: string }).error
        : '';
    if (reason.includes('window wider')) return WINDOW_ERROR;
    if (reason.includes('pattern')) return PATTERN_ERROR;
    if (status === 503 || reason.includes('timed out')) return TIMEOUT_ERROR;
    return reason || `Ошибка поиска (${status})`;
}

export async function runTextSearch(
    p: TextSearchParams,
    signal?: AbortSignal,
): Promise<TextSearchAnswer> {
    const response = await fetch(buildSearchUrl(p), { signal });
    const body = await response.json().catch(() => null);
    if (!response.ok || !body) throw new Error(searchErrorText(response.status, body));
    return body as TextSearchAnswer;
}

export interface SnippetSegment {
    text: string;
    match: boolean;
}

// Case-insensitive split of the snippet around the pattern; the pieces
// render as plain text nodes, so HTML in a payload stays escaped.
export function highlightSegments(snippet: string, pattern: string): SnippetSegment[] {
    if (snippet.length === 0) return [];
    if (pattern.length === 0) return [{ text: snippet, match: false }];
    const hay = snippet.toLowerCase();
    const needle = pattern.toLowerCase();
    const out: SnippetSegment[] = [];
    let from = 0;
    for (;;) {
        const at = hay.indexOf(needle, from);
        if (at === -1) {
            if (from < snippet.length) out.push({ text: snippet.slice(from), match: false });
            return out;
        }
        if (at > from) out.push({ text: snippet.slice(from, at), match: false });
        out.push({ text: snippet.slice(at, at + needle.length), match: true });
        from = at + needle.length;
    }
}

// Ingestion stores seconds; the route documents milliseconds. Values
// already at ms scale pass through untouched.
export function formatHitTime(ts: number): string {
    const ms = ts > 1_000_000_000_000 ? ts : ts * 1000;
    return new Date(ms).toLocaleTimeString();
}

export interface TextSearchUiState {
    draft: string;
    executed: string | null;
    window: SearchWindow | null;
    error: string;
}

export type TextSearchUiAction =
    | { type: 'change'; value: string }
    | { type: 'submit'; window: SearchWindow }
    | { type: 'key'; key: string; window: SearchWindow };

export const initialTextSearchUi: TextSearchUiState = {
    draft: '',
    executed: null,
    window: null,
    error: '',
};

// The request arms only on submit (button) or Enter; editing the input
// disarms it, since its results describe an abandoned pattern.
export function textSearchUiReducer(
    state: TextSearchUiState,
    action: TextSearchUiAction,
): TextSearchUiState {
    switch (action.type) {
        case 'change':
            if (action.value === state.draft) return { ...state, error: '' };
            return { draft: action.value, executed: null, window: null, error: '' };
        case 'key':
            return action.key === 'Enter'
                ? textSearchUiReducer(state, { type: 'submit', window: action.window })
                : state;
        case 'submit':
            if (!isValidPattern(state.draft)) {
                return { ...state, executed: null, window: null, error: PATTERN_ERROR };
            }
            return { ...state, executed: state.draft, window: action.window, error: '' };
    }
}
