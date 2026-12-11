import { Fragment } from 'react';
import { PacketInfoRow } from './packetInfo';

// The facts block: a direct child span per grid cell, so each label and
// value lands in its own column of .packet-info.
export function PacketInfo({ rows }: { rows: PacketInfoRow[] }) {
    return (
        <div className="packet-info">
            {rows.map((row) => (
                <Fragment key={row.label}>
                    <span className="packet-info-label">{row.label}</span>
                    <span className="packet-info-value">{row.value}</span>
                </Fragment>
            ))}
        </div>
    );
}
