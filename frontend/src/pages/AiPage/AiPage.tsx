import './AiPage.css';
import { NotImplemented } from '../../components/NotImplemented';
import { AiColumn } from './AiColumn';
import { McpColumn } from './McpColumn';

export function AiPage() {
    return (
        <div className="AiPage">
            <div className="ai-columns">
                <McpColumn />
                <AiColumn title="JEV" disabled>
                    <NotImplemented />
                </AiColumn>
                <AiColumn title="Авто-триаж" disabled>
                    <NotImplemented />
                </AiColumn>
            </div>
        </div>
    );
}
