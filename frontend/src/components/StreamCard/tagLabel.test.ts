import { describe, expect, it } from 'vitest';
import { tagLabel } from './tagLabel';

describe('tagLabel', () => {
    it('shows the count from two', () => {
        expect(tagLabel('flag', 7)).toBe('flag ×7');
        expect(tagLabel('flag', 1)).toBe('flag');
        expect(tagLabel('flag', 2)).toBe('flag ×2');
    });

    it('keeps the name when the count is absent', () => {
        expect(tagLabel('flag', undefined)).toBe('flag');
    });
});
