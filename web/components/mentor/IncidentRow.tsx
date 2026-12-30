'use client';

// One line of the incident list. The evidence is in IncidentDetail.
import type { Incident } from '@/lib/mentor/db';
import { categoryOf, clock, countOf, known, severityOf } from './labels';

interface Props {
  incident: Incident;
  current: boolean;
  onSelect: (id: string) => void;
}

export default function IncidentRow({ incident: inc, current, onSelect }: Props) {
  const sev = severityOf(inc.severity);
  const who = known(inc.source_ip) ?? known(inc.target_user);
  return (
    <li className="animate-fade-in border-b border-border">
      <button
        type="button"
        onClick={() => onSelect(inc.id)}
        aria-current={current ? 'true' : undefined}
        className={`focus-ring-inset relative block w-full py-3 pl-5 pr-4 text-left transition-colors hover:bg-muted/60 active:bg-muted ${current ? 'lg:bg-muted' : ''}`}
      >
        <span aria-hidden className={`absolute inset-y-0 left-0 w-1 ${sev.bar}`} />
        <span className="flex items-baseline justify-between gap-3">
          <span className="truncate text-sm font-medium text-foreground">{categoryOf(inc.category).label}</span>
          <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">{clock(inc.last_seen)}</span>
        </span>
        <span className="mt-1 flex items-baseline justify-between gap-3 text-[13px] text-muted-foreground">
          <span className="truncate">
            {who && <span className="font-mono text-xs">{who}, </span>}
            <span className="tabular-nums">{countOf(inc)}</span>
          </span>
          <span className={`shrink-0 font-medium ${sev.text}`}>{sev.label}</span>
        </span>
      </button>
    </li>
  );
}
