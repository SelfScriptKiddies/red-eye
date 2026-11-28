import { describe, it, expect } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { AiPage } from './AiPage';

const STUB_TEXT = 'Not implemented yet...';

const text = (html: string) => html.replace(/<[^>]+>/g, '');

function column(html: string, title: string): string {
    const start = html.indexOf(`<section class="ai-col" aria-label="${title}">`);
    expect(start, `no column titled ${title}`).toBeGreaterThanOrEqual(0);
    return html.slice(start, html.indexOf('</section>', start));
}

describe('AiPage', () => {
    const html = () => renderToStaticMarkup(<AiPage />);

    it('keeps the MCP, JEV and auto-triage columns in that order', () => {
        const positions = ['MCP', 'JEV', 'Авто-триаж'].map(title => html().indexOf(`aria-label="${title}">`));
        expect(positions.every(position => position >= 0)).toBe(true);
        expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    });

    it('leaves the MCP column live', () => {
        const mcp = column(html(), 'MCP');
        expect(mcp).toContain('<h2>MCP</h2>');
        expect(mcp).toContain('+ Токен');
        expect(mcp).not.toContain(STUB_TEXT);
        expect(mcp).not.toContain('aria-disabled="true"');
    });

    describe.each(['JEV', 'Авто-триаж'])('%s column', title => {
        const stub = () => column(html(), title);

        it('keeps its title and shows the stub as its whole body', () => {
            const body = stub();
            expect(body).toContain(`<h2>${title}</h2>`);
            expect(text(body)).toBe(title + STUB_TEXT);
            expect(body).toContain('aria-disabled="true"');
        });

        it('has nothing to operate', () => {
            const body = stub();
            expect(body).not.toContain('Настройки');
            expect(body).not.toMatch(/<(button|input|select|textarea|a|form|summary|details)\b/);
            expect(body).not.toMatch(/tabindex|href=/);
        });
    });
});
