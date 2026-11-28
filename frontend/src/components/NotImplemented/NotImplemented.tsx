import './NotImplemented.css';

export function NotImplemented({ label }: { label?: string }) {
    return (
        <div
            className="not-implemented"
            role={label ? 'group' : undefined}
            aria-label={label}
            aria-disabled="true"
        >
            Not implemented yet...
        </div>
    );
}
