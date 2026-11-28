import { describe, it, expect } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { AiPage } from './AiPage';

const STUB_TEXT = 'Not implemented yet...';

const text = (html: string) => html.replace(/<[^>]+>/g, '');

type Column = { title: string; className: string; body: string };

function columns(html: string): Column[] {
    return [...html.matchAll(/<section class="([^"]*)" aria-label="([^"]*)">/g)].map(match => {
        const start = match.index ?? 0;
        return { title: match[2], className: match[1], body: html.slice(start, html.indexOf('</section>', start)) };
    });
}

function column(html: string, title: string): Column {
    const found = columns(html).find(item => item.title === title);
    if (!found) throw new Error(`no column titled ${title}`);
    return found;
}

describe('AiPage', () => {
    const html = () => renderToStaticMarkup(<AiPage />);

    it('keeps the MCP, JEV and auto-triage columns in that order', () => {
        expect(columns(html()).map(item => item.title)).toEqual(['MCP', 'JEV', 'Авто-триаж']);
    });

    it('marks only the JEV and auto-triage columns as disabled', () => {
        expect(columns(html()).map(({ title, className }) => [title, className])).toEqual([
            ['MCP', 'ai-col'],
            ['JEV', 'ai-col ai-col--disabled'],
            ['Авто-триаж', 'ai-col ai-col--disabled'],
        ]);
    });

    it('leaves the MCP column live', () => {
        const mcp = column(html(), 'MCP').body;
        expect(mcp).toContain('<h2>MCP</h2>');
        expect(mcp).toContain('+ Токен');
        expect(mcp).not.toContain(STUB_TEXT);
        expect(mcp).not.toContain('aria-disabled="true"');
    });

    describe.each(['JEV', 'Авто-триаж'])('%s column', title => {
        const stub = () => column(html(), title).body;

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
