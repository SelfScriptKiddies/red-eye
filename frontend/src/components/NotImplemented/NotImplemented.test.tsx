import { describe, it, expect } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { NotImplemented } from './NotImplemented';

const STUB_TEXT = 'Not implemented yet...';

const text = (html: string) => html.replace(/<[^>]+>/g, '');

describe('NotImplemented', () => {
    it('says the feature is missing and is switched off', () => {
        const html = renderToStaticMarkup(<NotImplemented />);
        expect(text(html)).toBe(STUB_TEXT);
        expect(html).toContain('aria-disabled="true"');
        expect(html).not.toContain('aria-label');
    });

    it.each(['JEV', 'SOC Triage'])('is named after the %s panel it replaces', label => {
        const html = renderToStaticMarkup(<NotImplemented label={label} />);
        expect(html).toContain(`role="group" aria-label="${label}"`);
        expect(text(html)).toBe(STUB_TEXT);
        expect(html).toContain('aria-disabled="true"');
    });

    it('offers nothing to click, type into or tab to', () => {
        const html = renderToStaticMarkup(<NotImplemented label="SOC Triage" />);
        expect(html).not.toMatch(/<(button|input|select|textarea|a|form|summary|details)\b/);
        expect(html).not.toMatch(/tabindex|href=|contenteditable/);
    });
});
