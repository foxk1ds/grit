'use client';

// Left column: brand, screen switch and the attack scenario buttons.
import { Loader2, Play } from 'lucide-react';
import AppNav from '@/components/AppNav';
import type { Scenario } from '@/lib/mentor/scenarios';

export type ScenarioButton = Pick<Scenario, 'id' | 'title' | 'skill' | 'difficulty'>;

interface Props {
  scenarios: ScenarioButton[];
  busy: string | null;
  disabled: boolean;
  onStart: (id: string) => void;
}

export default function AttackSidebar({ scenarios, busy, disabled, onStart }: Props) {
  return (
    <aside aria-label="Attack scenarios" className="flex shrink-0 flex-col border-b border-border bg-panel md:w-[260px] md:border-b-0 md:border-r">
      <div className="flex h-14 shrink-0 items-center border-b border-border px-4">
        <AppNav current="/mentor" />
      </div>

      <div className="thin-scrollbar min-h-0 flex-1 overflow-y-auto px-2 py-2 md:py-4">
        <h2 className="px-2 text-sm font-semibold text-foreground">Start an attack</h2>
        <p className="mt-1 hidden px-2 text-[13px] leading-relaxed text-muted-foreground md:block">
          Writes fake lines into the demo log. Grit reads them like a real attack.
        </p>
        <ul className="mt-1 md:mt-3 md:space-y-1">
          {scenarios.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                disabled={disabled || busy !== null}
                onClick={() => onStart(s.id)}
                className="focus-ring group flex min-h-11 w-full items-center gap-3 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-muted active:bg-border disabled:pointer-events-none disabled:opacity-50 md:items-start md:py-2.5"
              >
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-border text-foreground transition-colors group-hover:border-foreground group-hover:bg-foreground group-hover:text-app">
                  {busy === s.id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-label="Running" />
                  ) : (
                    <Play className="ml-0.5 h-3 w-3 fill-current" aria-hidden />
                  )}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-sm leading-snug text-foreground">{s.title}</span>
                  <span className="mt-0.5 hidden text-[13px] text-muted-foreground md:block">Level {s.difficulty}</span>
                </span>
              </button>
            </li>
          ))}
          {scenarios.length === 0 && <li className="px-2 text-[13px] text-muted-foreground">Loading scenarios…</li>}
        </ul>
      </div>
    </aside>
  );
}
