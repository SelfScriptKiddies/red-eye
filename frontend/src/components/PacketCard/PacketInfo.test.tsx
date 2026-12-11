import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { Fragment } from 'react';
import type { ReactElement } from 'react';
import { PacketInfo } from './PacketInfo';
import { PacketInfoRow } from './packetInfo';

const rows: PacketInfoRow[] = [
    { label: 'Время', value: '12:00:00.123' },
    { label: 'TTL', value: '64' },
];

describe('packetInfoGridGetsLabelAndValueSpansDirectly', () => {
    it('renders one label span and one value span per row under the grid', () => {
        const html = renderToStaticMarkup(<PacketInfo rows={rows} />);
        expect(html).toBe(
            '<div class="packet-info">' +
            '<span class="packet-info-label">Время</span>' +
            '<span class="packet-info-value">12:00:00.123</span>' +
            '<span class="packet-info-label">TTL</span>' +
            '<span class="packet-info-value">64</span>' +
            '</div>',
        );
        expect(html).not.toContain('packet-info-row');
    });

    it('keys every row by its label and holds no wrapper element', () => {
        const block = PacketInfo({ rows }) as {
            props: { children: ReactElement[] };
        };
        expect(block.props.children.map((child) => child.key)).toEqual(['Время', 'TTL']);
        expect(block.props.children.every((child) => child.type === Fragment)).toBe(true);
    });
});
