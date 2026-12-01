// Compact per-packet facts for the info toggle on a packet card: the rows
// are precomputed here so the card stays a pure renderer.

export interface PacketInfoRow {
    label: string;
    value: string;
}

const pad = (n: number, width: number): string => String(n).padStart(width, '0');

export function packetInfo(
    packet: {
        timestamp: number;
        timestamp_microseconds?: number;
        direction: string;
        ttl?: number | null;
        packet_data: string;
    },
    stream: { src_ip?: string; dst_ip?: string } | undefined,
): PacketInfoRow[] {
    const ms = packet.timestamp * 1000 + Math.floor((packet.timestamp_microseconds ?? 0) / 1000);
    const d = new Date(ms);
    const time =
        `${pad(d.getHours(), 2)}:${pad(d.getMinutes(), 2)}:${pad(d.getSeconds(), 2)}` +
        `.${pad(d.getMilliseconds(), 3)}`;
    const length = atob(packet.packet_data).length;
    return [
        { label: 'Время', value: time },
        { label: 'Длина', value: String(length) },
        { label: 'TTL', value: packet.ttl == null ? '-' : String(packet.ttl) },
        {
            label: 'Адреса',
            value: stream ? `${stream.src_ip ?? '?'} -> ${stream.dst_ip ?? '?'}` : '-',
        },
        { label: 'Направление', value: packet.direction === 'orig' ? 'out' : 'in' },
    ];
}
