import { ReactNode } from 'react';

type AiColumnProps = {
    title: string;
    action?: ReactNode;
    disabled?: boolean;
    children: ReactNode;
};

export function AiColumn({ title, action, disabled = false, children }: AiColumnProps) {
    return (
        <section className={disabled ? 'ai-col ai-col--disabled' : 'ai-col'} aria-label={title}>
            <div className="ai-col-header">
                <h2>{title}</h2>
                {action}
            </div>
            <div className="ai-col-body">{children}</div>
        </section>
    );
}
