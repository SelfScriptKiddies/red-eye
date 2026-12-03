import { describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MainPage } from './MainPage';

vi.mock('../../lib/api', () => ({
    apiFetch: vi.fn().mockResolvedValue(null),
}));

const renderPage = (statsRate: unknown): string => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    if (statsRate !== undefined) {
        client.setQueryData(['statsRate'], statsRate);
    }
    return renderToStaticMarkup(
        <QueryClientProvider client={client}>
            <MainPage />
        </QueryClientProvider>,
    );
};

describe('packetCounterCard', () => {
    it('leads with payload packets and counts all tcp/ip packets below', () => {
        const html = renderPage({ packets_per_minute: 120, payload_packets_per_minute: 45 });
        expect(html).toContain('Пакеты с данными/мин');
        expect(html).toContain('>45</div>');
        expect(html).toContain('tcp/ip-пакетов/мин: 120');
    });

    it('shows dashes for both counters while the rate is unknown', () => {
        const html = renderPage(undefined);
        expect(html).toContain('>—</div>');
        expect(html).toContain('tcp/ip-пакетов/мин: —');
    });
});
