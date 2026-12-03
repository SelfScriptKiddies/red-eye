import { useEffect, useReducer, useRef } from 'react';
import type { KeyboardEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
    TextSearchAnswer,
    TextSearchHit,
    formatHitTime,
    highlightSegments,
    initialTextSearchUi,
    isValidPattern,
    resolveSearchWindow,
    runTextSearch,
    textSearchUiReducer,
} from '../../lib/textSearch';
import { buildPacketsUrl } from '../../lib/streamsLink';
import './TextSearchBox.css';

export interface TextSearchBoxProps {
    /** Page service filter as a numeric id, or null when none is active. */
    serviceId: number | null;
    startSec: number | null;
    endSec: number | null;
    /** Restored /packets?q=... value; arms one search on load. */
    initialQuery?: string;
    /** Executed pattern changes; null when the results were cleared. */
    onSearchChange?: (q: string | null) => void;
}

export function TextSearchBox({ serviceId, startSec, endSec, initialQuery, onSearchChange }: TextSearchBoxProps) {
    const [ui, dispatch] = useReducer(textSearchUiReducer, initialTextSearchUi);

    // Boot restore skips the report: the URL already carries q, and an
    // early rewrite from unapplied boot selections would drop parameters.
    const bootArmedRef = useRef(false);
    useEffect(() => {
        if (bootArmedRef.current || !initialQuery || !isValidPattern(initialQuery)) return;
        bootArmedRef.current = true;
        dispatch({ type: 'change', value: initialQuery });
        dispatch({ type: 'submit', window: resolveSearchWindow(startSec, endSec, Date.now()) });
    }, [initialQuery, startSec, endSec]);

    const reportedRef = useRef<string | null>(null);
    useEffect(() => {
        if (!ui.executed) return;
        if (bootArmedRef.current) {
            bootArmedRef.current = false;
            reportedRef.current = ui.executed;
            return;
        }
        if (reportedRef.current === ui.executed) return;
        reportedRef.current = ui.executed;
        onSearchChange?.(ui.executed);
    }, [ui.executed, onSearchChange]);

    const search = useQuery({
        // The pattern and the window in the key: a new search aborts the
        // previous request through TanStack's per-key signal.
        queryKey: ['textSearch', ui.executed, ui.window?.start ?? 0, ui.window?.end ?? 0, serviceId],
        enabled: ui.executed !== null && ui.window !== null,
        // A bounded search failing 400/503 gains nothing from retries;
        // the reason must show at once.
        retry: false,
        queryFn: ({ signal }) => {
            if (ui.executed === null || ui.window === null) throw new Error('no search armed');
            return runTextSearch(
                { q: ui.executed, serviceId: serviceId ?? undefined, start: ui.window.start, end: ui.window.end },
                signal,
            );
        },
    });

    const submit = () => dispatch({ type: 'submit', window: resolveSearchWindow(startSec, endSec, Date.now()) });
    const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
        if (e.key !== 'Enter') return;
        e.preventDefault();
        dispatch({ type: 'key', key: e.key, window: resolveSearchWindow(startSec, endSec, Date.now()) });
    };

    return (
        <div className="text-search">
            <div className="text-search-controls">
                <input
                    className="text-search-input"
                    type="text"
                    value={ui.draft}
                    onChange={e => dispatch({ type: 'change', value: e.target.value })}
                    onKeyDown={handleKeyDown}
                    placeholder="ASCII-подстрока, 3-128 символов"
                    aria-label="Текстовый поиск по пакетам"
                />
                <button className="text-search-btn" onClick={submit}>Поиск</button>
            </div>
            {ui.error && <div className="text-search-note text-search-error">{ui.error}</div>}
            {ui.window?.clipped && <div className="text-search-note">окно поиска ограничено 5 минутами</div>}
            {ui.executed !== null && search.isPending && <div className="text-search-note">Поиск...</div>}
            {search.isError && <div className="text-search-note text-search-error">{search.error.message}</div>}
            {ui.executed !== null && search.data && (
                <TextSearchResults data={search.data} pattern={ui.executed} />
            )}
        </div>
    );
}

export function TextSearchResults({ data, pattern }: { data: TextSearchAnswer; pattern: string }) {
    return (
        <div className="text-search-results">
            <div className="text-search-count">
                Найдено: {data.hits}
                {data.truncated && <span className="text-search-more"> (и ещё …)</span>}
            </div>
            {data.items.length === 0 ? (
                <div className="text-search-empty">Ничего не найдено</div>
            ) : (
                data.items.map(item => (
                    <TextSearchHitRow key={`${item.stream_id}:${item.packet_id}`} item={item} pattern={pattern} />
                ))
            )}
        </div>
    );
}

export function TextSearchHitRow({ item, pattern }: { item: TextSearchHit; pattern: string }) {
    return (
        <div className="text-search-hit">
            <span className="text-search-service">{item.service_name}</span>
            <span className="text-search-time">{formatHitTime(item.timestamp)}</span>
            <code className="text-search-snippet">
                {highlightSegments(item.snippet, pattern).map((seg, i) => seg.match
                    ? <mark key={i}>{seg.text}</mark>
                    : <span key={i}>{seg.text}</span>)}
            </code>
            <a
                className="text-search-open"
                href={buildPacketsUrl('', { streams: [item.stream_id], packet: item.packet_id })}
            >
                открыть пакет
            </a>
        </div>
    );
}
