import { describe, expect, it } from 'vitest';
import { packetInfo } from './packetInfo';

describe('packetInfo', () => {
    it('packetInfo_lists_time_length_ttl_and_addresses', () => {
        const rows = packetInfo(
            {
                timestamp: 1700000000,
                timestamp_microseconds: 123000,
                direction: 'dest',
                ttl: 64,
                packet_data: 'AQID',
            },
            { src_ip: '10.0.0.1/32', dst_ip: '10.0.0.9/32' },
        );
        expect(rows).toHaveLength(5);
        expect(rows[0].value).toMatch(/^\d{2}:\d{2}:\d{2}\.123$/);
        expect(rows[1].value).toBe('3');
        expect(rows[2].value).toBe('64');
        expect(rows[3].value).toBe('10.0.0.1/32 -> 10.0.0.9/32');
        expect(rows[4].value).toBe('in');
    });

    it('packetInfo_shows_a_dash_without_ttl', () => {
        const rows = packetInfo(
            { timestamp: 1700000000, direction: 'orig', ttl: null, packet_data: 'AQID' },
            undefined,
        );
        expect(rows[2].value).toBe('-');
        expect(rows[4].value).toBe('out');
    });
});
