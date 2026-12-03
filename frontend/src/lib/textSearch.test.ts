import { describe, expect, it, vi } from 'vitest';
import {
    PATTERN_ERROR,
    SEARCH_WINDOW_MS,
    buildSearchUrl,
    highlightSegments,
    initialTextSearchUi,
    isValidPattern,
    resolveSearchWindow,
    runTextSearch,
    textSearchUiReducer,
    TextSearchUiState,
} from './textSearch';

const NOW = 1_700_000_000_000;
const WIN = resolveSearchWindow(null, null, NOW);

const armed = (draft: string, window = WIN): TextSearchUiState =>
    textSearchUiReducer({ ...initialTextSearchUi, draft }, { type: 'submit', window });

describe('pattern bounds', () => {
    it('accepts printable ascii of 3 to 128 characters', () => {
        expect(isValidPattern('abc')).toBe(true);
        expect(isValidPattern('a'.repeat(128))).toBe(true);
        expect(isValidPattern('ab')).toBe(false);
        expect(isValidPattern('a'.repeat(129))).toBe(false);
        expect(isValidPattern('')).toBe(false);
    });

    it('rejects bytes outside 0x20..0x7e', () => {
        expect(isValidPattern('tab\there')).toBe(false);
        expect(isValidPattern('флаг')).toBe(false);
        expect(isValidPattern('ok flag')).toBe(true);
    });
});

describe('searchRunsOnlyOnButtonOrEnter', () => {
    it('typing never arms a request', () => {
        let s = initialTextSearchUi;
        for (const v of ['a', 'ab', 'abc']) s = textSearchUiReducer(s, { type: 'change', value: v });
        expect(s.draft).toBe('abc');
        // `executed` is the only thing that enables the fetch.
        expect(s.executed).toBeNull();
        expect(s.window).toBeNull();
    });

    it('a button press arms exactly one request', () => {
        const s = armed('abc');
        expect(s.executed).toBe('abc');
        expect(s.window).toEqual(WIN);
        expect(s.error).toBe('');
    });

    it('Enter arms exactly one request, other keys do nothing', () => {
        const base = { ...initialTextSearchUi, draft: 'flag' };
        const entered = textSearchUiReducer(base, { type: 'key', key: 'Enter', window: WIN });
        expect(entered.executed).toBe('flag');
        const other = textSearchUiReducer(base, { type: 'key', key: 'a', window: WIN });
        expect(other).toBe(base);
    });

    it('editing after a search disarms it at once', () => {
        const s = textSearchUiReducer(armed('abc'), { type: 'change', value: 'abcd' });
        expect(s.executed).toBeNull();
        expect(s.window).toBeNull();
    });

    it('an invalid pattern shows the reason and arms nothing', () => {
        const s = textSearchUiReducer({ ...initialTextSearchUi, draft: 'ab' }, { type: 'submit', window: WIN });
        expect(s.executed).toBeNull();
        expect(s.error).toBe(PATTERN_ERROR);
    });
});

describe('searchSendsTheFiveMinuteWindow', () => {
    it('defaults to the last five minutes', () => {
        const w = resolveSearchWindow(null, null, NOW);
        expect(w.end).toBe(NOW);
        expect(w.end - w.start).toBe(SEARCH_WINDOW_MS);
        expect(w.clipped).toBe(false);
    });

    it('clips a wider selection to its last five minutes', () => {
        const w = resolveSearchWindow(1_000, 1_600, NOW);
        expect(w.end).toBe(1_600_000);
        expect(w.end - w.start).toBe(SEARCH_WINDOW_MS);
        expect(w.clipped).toBe(true);
    });

    it('keeps a selection within the cap untouched', () => {
        const w = resolveSearchWindow(1_000, 1_300, NOW);
        expect(w.start).toBe(1_000_000);
        expect(w.end).toBe(1_300_000);
        expect(w.clipped).toBe(false);
    });

    it('the request url carries q, the window and service_id only when selected', async () => {
        const urls: string[] = [];
        const ok = () => new Response(
            JSON.stringify({ hits: 0, items: [], truncated: false, took_ms: 1 }),
            { status: 200 },
        );
        const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
            urls.push(String(input));
            return ok();
        });
        vi.stubGlobal('fetch', fetchStub);
        try {
            await runTextSearch({ q: 'flag{1}', serviceId: 7, start: 1_300_000, end: 1_600_000 });
            const u = new URL(urls[0], 'http://x');
            expect(u.pathname).toBe('/api/search/text');
            expect(u.searchParams.get('q')).toBe('flag{1}');
            expect(u.searchParams.get('service_id')).toBe('7');
            expect(u.searchParams.get('start_time')).toBe('1300000');
            expect(u.searchParams.get('end_time')).toBe('1600000');

            await runTextSearch({ q: 'plain', start: 0, end: SEARCH_WINDOW_MS });
            const u2 = new URL(urls[1], 'http://x');
            expect(u2.searchParams.has('service_id')).toBe(false);
            expect(buildSearchUrl({ q: 'plain', start: 0, end: SEARCH_WINDOW_MS }))
                .toBe('/api/search/text?q=plain&start_time=0&end_time=300000');
        } finally {
            vi.unstubAllGlobals();
        }
    });
});

describe('highlightSegments', () => {
    it('marks every occurrence case-insensitively', () => {
        expect(highlightSegments('a Flag and a flag', 'flag')).toEqual([
            { text: 'a ', match: false },
            { text: 'Flag', match: true },
            { text: ' and a ', match: false },
            { text: 'flag', match: true },
        ]);
    });

    it('keeps a non-matching snippet whole', () => {
        expect(highlightSegments('nothing here', 'zzzz')).toEqual([
            { text: 'nothing here', match: false },
        ]);
        expect(highlightSegments('', 'abc')).toEqual([]);
    });
});
