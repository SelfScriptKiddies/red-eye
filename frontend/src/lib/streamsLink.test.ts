import { describe, it, expect } from 'vitest';
import {
    parseStreamsParam,
    buildAgentLink,
    buildShareLink,
    buildPacketsUrl,
    parsePacketsUrl,
    resolveRoute,
    MAX_AGENT_LINK_IDS,
} from './streamsLink';
import {
    initialTextSearchUi,
    resolveSearchWindow,
    textSearchUiReducer,
} from './textSearch';

describe('parseStreamsParam', () => {
    it('parses comma separated ids', () => {
        expect(parseStreamsParam('1,2,3')).toEqual([1, 2, 3]);
    });

    it('parses a single id and tolerates spaces', () => {
        expect(parseStreamsParam('42')).toEqual([42]);
        expect(parseStreamsParam(' 7 , 8 ')).toEqual([7, 8]);
    });

    it('returns empty for null, empty and junk-only values', () => {
        expect(parseStreamsParam(null)).toEqual([]);
        expect(parseStreamsParam(undefined)).toEqual([]);
        expect(parseStreamsParam('')).toEqual([]);
        expect(parseStreamsParam('abc,def')).toEqual([]);
    });

    it('drops non-numeric and non-positive tokens', () => {
        expect(parseStreamsParam('1,x,2')).toEqual([1, 2]);
        expect(parseStreamsParam('0,-5,3')).toEqual([3]);
    });
});

describe('buildAgentLink', () => {
    it('builds a streams url on the given origin', () => {
        const { url, truncated } = buildAgentLink('https://red-eye.example.com', [1, 2, 3]);
        expect(url).toBe('https://red-eye.example.com/packets?streams=1,2,3');
        expect(truncated).toBe(false);
    });

    it('caps the id list at 25 and flags truncation', () => {
        const ids = Array.from({ length: MAX_AGENT_LINK_IDS + 5 }, (_, i) => i + 1);
        const { url, truncated } = buildAgentLink('https://x', ids);
        expect(url).toBe(`https://x/packets?streams=${Array.from({ length: MAX_AGENT_LINK_IDS }, (_, i) => i + 1).join(',')}`);
        expect(truncated).toBe(true);
    });

    it('keeps a list at the cap intact', () => {
        const ids = Array.from({ length: MAX_AGENT_LINK_IDS }, (_, i) => i + 1);
        const { truncated } = buildAgentLink('https://x', ids);
        expect(truncated).toBe(false);
    });
});

describe('buildShareLink', () => {
    it('builds the MCP-canonical streams url without a note', () => {
        const { url, note } = buildShareLink('https://red-eye.example.com', [1, 2, 3]);
        expect(url).toBe('https://red-eye.example.com/packets?streams=1,2,3');
        expect(note).toBe('');
    });

    it('emits a cap note when the selection is truncated', () => {
        const ids = Array.from({ length: MAX_AGENT_LINK_IDS + 1 }, (_, i) => i + 1);
        const { url, note } = buildShareLink('https://x', ids);
        expect(url).toBe(`https://x/packets?streams=${Array.from({ length: MAX_AGENT_LINK_IDS }, (_, i) => i + 1).join(',')}`);
        expect(note).toContain('25');
    });
});

describe('buildPacketsUrl', () => {
    it('buildPacketsUrl_emits_the_canonical_order', () => {
        const url = buildPacketsUrl('', { tag: 'flag', streams: [7, 8], from: 10, to: 20, packet: 99 });
        expect(url).toBe('/packets?streams=7,8&tag=flag&from=10&to=20&packet=99');
    });

    it('buildPacketsUrl_omits_absent_parameters_and_encodes_names', () => {
        const url = buildPacketsUrl('https://x', { service: 'web 1/2' });
        expect(url).toBe('https://x/packets?service=web%201%2F2');
    });
});

describe('parsePacketsUrl', () => {
    it('parsePacketsUrl_reads_every_parameter', () => {
        const p = parsePacketsUrl('?service=web&streams=1,2&tag=flag&from=10&to=20&packet=3');
        expect(p).toEqual({ service: 'web', streams: [1, 2], tag: 'flag', from: 10, to: 20, packet: 3 });
    });

    it('parsePacketsUrl_returns_an_empty_object_without_parameters', () => {
        expect(parsePacketsUrl('')).toEqual({});
    });
});

describe('resolveRoute', () => {
    const services = [
        { id: 4, name: 'dup' },
        { id: 5, name: 'dup' },
        { id: 6, name: 'other' },
    ];
    const tags = [
        { id: 'a1', name: 'flag' },
        { id: 'b2', name: 'Flag Heavy' },
    ];

    it('resolveRoute_maps_a_name_to_every_id', () => {
        expect(resolveRoute({ service: 'dup' }, services, []).serviceIds).toEqual(['4', '5']);
        expect(resolveRoute({ service: 'DUP' }, services, []).serviceIds).toEqual(['4', '5']);
        expect(resolveRoute({ tag: 'flag heavy' }, [], tags).tagIds).toEqual(['b2']);
    });

    it('resolveRoute_maps_an_id_directly', () => {
        expect(resolveRoute({ service: '6' }, services, []).serviceIds).toEqual(['6']);
        expect(resolveRoute({ tag: 'a1' }, [], tags).tagIds).toEqual(['a1']);
    });

    it('resolveRoute_flags_unknown_service_and_tag', () => {
        const route = resolveRoute({ service: 'ghost', tag: 'nope' }, services, tags);
        expect(route.serviceIds).toEqual([]);
        expect(route.tagIds).toEqual([]);
        expect(route.notice).toContain('ghost');
        expect(route.notice).toContain('nope');
    });

    it('resolveRoute_reads_the_window_and_packet', () => {
        const route = resolveRoute(parsePacketsUrl('?from=100&to=200&packet=7'), [], []);
        expect(route.startTime).toBe(100);
        expect(route.endTime).toBe(200);
        expect(route.packetId).toBe(7);
        expect(route.streamIds).toEqual([]);
        expect(route.notice).toBe('');
    });

    it('resolveRoute_drops_a_non_integer_window', () => {
        const route = resolveRoute(parsePacketsUrl('?from=abc&to=1.5&packet=x'), [], []);
        expect(route.startTime).toBeNull();
        expect(route.endTime).toBeNull();
        expect(route.packetId).toBeNull();
    });
});

describe('buildShareLink range', () => {
    it('buildShareLink_includes_the_time_window', () => {
        const { url, note } = buildShareLink('https://x', [1, 2], { from: 5, to: 9 });
        expect(url).toBe('https://x/packets?streams=1,2&from=5&to=9');
        expect(note).toBe('');
    });
});

describe('urlCarriesQAndIsRestoredOnLoad', () => {
    const NOW = 1_700_000_000_000;

    it('emits q right after tag in the canonical order', () => {
        const url = buildPacketsUrl('', {
            service: 'web', streams: [1], tag: 'flag', q: 'abc', from: 1, to: 2,
        });
        expect(url).toBe('/packets?service=web&streams=1&tag=flag&q=abc&from=1&to=2');
    });

    it('buildShareLink carries the active pattern', () => {
        const { url } = buildShareLink('https://x', [3], undefined, 'abc');
        expect(url).toBe('https://x/packets?streams=3&q=abc');
    });

    it('parses a valid q and ignores other lengths and non-ascii', () => {
        expect(parsePacketsUrl('?q=abc').q).toBe('abc');
        expect(parsePacketsUrl('?q=ab').q).toBeUndefined();
        expect(parsePacketsUrl(`?q=${'a'.repeat(129)}`).q).toBeUndefined();
        expect(parsePacketsUrl(`?q=${encodeURIComponent('флаг')}`).q).toBeUndefined();
    });

    it('a restored q arms the same search a user submit would', () => {
        const route = resolveRoute(parsePacketsUrl('?streams=5&packet=3&q=needle'), [], []);
        expect(route.q).toBe('needle');
        const w = resolveSearchWindow(null, null, NOW);
        const armed = textSearchUiReducer(
            textSearchUiReducer(initialTextSearchUi, { type: 'change', value: route.q! }),
            { type: 'submit', window: w },
        );
        expect(armed.executed).toBe('needle');
        expect(armed.window).toEqual(w);
        expect(armed.error).toBe('');
    });
});
