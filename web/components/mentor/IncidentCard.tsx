'use client';

// One incident. Log text is untrusted: it is rendered only as React text (escaped), never as HTML.
import type { Incident } from '@/lib/mentor/db';
import { categoryOf, clock, severityOf } from './labels';

interface Props {
  incident: Incident;
  selected: boolean;
  onSelect: (id: string) => void;
}

export default function IncidentCard({ incident: inc, selected, onSelect }: Props) {
  const cat = categoryOf(inc.category);
  const sev = severityOf(inc.severity);
  const Icon = cat.icon;
  return (
    <li className="animate-fade-in">
      <button
        type="button"
        onClick={() => onSelect(inc.id)}
        aria-pressed={selected}
        className={`focus-ring group relative flex w-full overflow-hidden rounded-lg border text-left transition-colors ${
          selected ? 'border-foreground/30 bg-muted' : 'border-border bg-elevated hover:bg-muted/50'
        }`}
      >
        <span aria-hidden className={`w-1 shrink-0 ${sev.bar}`} />
        <span className="min-w-0 flex-1 p-3">
          <span className="flex flex-wrap items-center gap-2">
            <Icon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
            <span className="text-sm font-medium text-foreground">{cat.label}</span>
            <span className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${sev.badge}`}>{sev.label}</span>
            <span className="ml-auto font-mono text-[11px] tabular-nums text-muted-foreground">
              {clock(inc.first_seen)}–{clock(inc.last_seen)}
            </span>
          </span>
          <span className="mt-2 flex flex-wrap gap-1.5">
            <span className="pill">from {inc.source_ip}</span>
            <span className="pill">user {inc.target_user}</span>
            <span className="pill">
              {inc.count} attempt{inc.count === 1 ? '' : 's'}
            </span>
          </span>
          {inc.lines.length > 0 && (
            <ol className="thin-scrollbar mt-3 max-h-40 overflow-auto rounded-md border border-border bg-panel p-2 font-mono text-[11px] leading-relaxed text-foreground/90">
              {inc.lines.map((line, i) => (
                <li key={i} className="flex gap-2 whitespace-pre">
                  <span className="w-4 shrink-0 select-none text-right text-muted-foreground">{i + 1}</span>
                  <span>{line}</span>
                </li>
              ))}
            </ol>
          )}
        </span>
      </button>
    </li>
  );
}
