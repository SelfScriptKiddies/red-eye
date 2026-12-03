import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { TextSearchHitRow, TextSearchResults } from './TextSearchBox';
import { runTextSearch, searchErrorText, TextSearchAnswer, TextSearchHit } from '../../lib/textSearch';

const HIT: TextSearchHit = {
    packet_id: 42,
    stream_id: 5,
    service_id: 7,
    service_name: 'vulnbox',
    timestamp: 1_700_000_000,
    snippet: 'see <FLAG> here',
};

const answer = (over: Partial<TextSearchAnswer>): TextSearchAnswer =>
    ({ hits: 0, items: [], truncated: false, took_ms: 1, ...over });

describe('searchRendersSnippetHighlightAndPacketLink', () => {
    it('highlights the match case-insensitively and escapes the snippet', () => {
        const html = renderToStaticMarkup(<TextSearchHitRow item={HIT} pattern="flag" />);
        expect(html).toContain('<mark>FLAG</mark>');
        expect(html).toContain('&lt;');
        expect(html).toContain('&gt;');
        expect(html).not.toContain('<FLAG>');
    });

    it('shows service and time and links to the packet anchor', () => {
        const html = renderToStaticMarkup(<TextSearchHitRow item={HIT} pattern="flag" />);
        expect(html).toContain('vulnbox');
        expect(html).not.toContain('undefined');
        expect(html).toContain('href="/packets?streams=5&amp;packet=42"');
        expect(html).toContain('открыть пакет');
    });
});

describe('searchShowsErrorsAndEmptyStates', () => {
    it('an empty answer shows the count and the empty state', () => {
        const html = renderToStaticMarkup(<TextSearchResults data={answer({})} pattern="abc" />);
        expect(html).toContain('Найдено: 0');
        expect(html).toContain('Ничего не найдено');
    });

    it('a truncated answer says so', () => {
        const html = renderToStaticMarkup(
            <TextSearchResults data={answer({ hits: 120, items: [HIT], truncated: true })} pattern="abc" />,
        );
        expect(html).toContain('Найдено: 120');
        expect(html).toContain('и ещё …');
    });

    it('maps the server reasons to the Russian notes', () => {
        expect(searchErrorText(400, { error: 'window wider than five minutes' })).toBe('окно шире 5 минут');
        expect(searchErrorText(400, { error: 'pattern must be 3 to 128 ascii characters' }))
            .toBe('паттерн 3–128 ASCII символов');
        expect(searchErrorText(503, { error: 'search timed out' })).toBe('поиск превысил 2 секунды');
    });

    it('a 503 answer rejects with the timeout reason', async () => {
        const fetchStub = vi.fn(async () => new Response(
            JSON.stringify({ error: 'search timed out' }),
            { status: 503 },
        ));
        vi.stubGlobal('fetch', fetchStub);
        try {
            await expect(runTextSearch({ q: 'abc', start: 0, end: 1 }))
                .rejects.toThrow('поиск превысил 2 секунды');
        } finally {
            vi.unstubAllGlobals();
        }
    });
});
