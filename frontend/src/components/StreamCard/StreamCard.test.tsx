import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { StreamCard } from './StreamCard';

// No first_packet_id on tag_stats: that branch builds a link from
// window.location.origin, which does not exist in the node environment.
const stream = (over: Record<string, any>) => ({
    id: 1,
    tags: [],
    tag_stats: [],
    favorite: false,
    dst_ip: '10.1.2.3',
    first_packet_time: 1_700_000_000,
    last_packet_time: 1_700_000_100,
    packet_count: 12,
    l7_protocol: 'http1',
    retention_state: 'live',
    segment_index: 1,
    ...over,
});

const noop = () => {};

const render = (streamObj: Record<string, any>) =>
    renderToStaticMarkup(<StreamCard streamObj={streamObj} onStreamClick={noop} onFavoriteToggle={noop} />);

describe('streamCardShowsTheServiceNameOnTheIpLine', () => {
    it('renders the chip before the IP with the name and a title', () => {
        const html = render(stream({ service_name: 'notes' }));
        expect(html).toContain('<span class="stream-service" title="Сервис: notes">notes</span>');
        expect(html).toContain('stream-ip-group"><span class="stream-service"');
        expect(html).toContain('10.1.2.3');
    });

    it('keeps the whole long name in the text and the title', () => {
        const long = 'a-very-long-service-name-that-the-css-cuts-with-an-ellipsis';
        const html = render(stream({ service_name: long }));
        expect(html).toContain(`>${long}</span>`);
        expect(html).toContain(`title="Сервис: ${long}"`);
    });

    it('escapes markup characters in the name', () => {
        const html = render(stream({ service_name: '<b>x</b>' }));
        expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
        expect(html).toContain('title="Сервис: &lt;b&gt;x&lt;/b&gt;"');
        expect(html).not.toContain('<b>');
    });

    it('renders no chip for an empty, blank or missing name', () => {
        for (const service_name of ['', '   ', undefined]) {
            const html = render(stream({ service_name }));
            expect(html).not.toContain('stream-service');
            expect(html).toContain('10.1.2.3');
        }
    });

    it('shows the chip without an IP when dst_ip is absent', () => {
        const html = render(stream({ dst_ip: undefined, service_name: 'notes' }));
        expect(html).toContain('stream-service');
        expect(html).toContain('Сервис: notes');
        expect(html).not.toContain('class="stream-ip"');
    });
});
