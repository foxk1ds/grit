'use client';

// Left column: brand, attack scenario buttons, theme switch and a link to the chat.
import Link from 'next/link';
import { Loader2, MessageSquare, Moon, Play, Sun } from 'lucide-react';
import type { Scenario } from '@/lib/mentor/scenarios';
import { categoryOf } from './labels';

export type ScenarioButton = Pick<Scenario, 'id' | 'title' | 'skill' | 'difficulty'>;

interface Props {
  scenarios: ScenarioButton[];
  busy: string | null;
  disabled: boolean;
  onStart: (id: string) => void;
  onToggleTheme: () => void;
}

export default function AttackSidebar({ scenarios, busy, disabled, onStart, onToggleTheme }: Props) {
  return (
    <aside aria-label="Attack scenarios" className="flex shrink-0 flex-col border-b border-border bg-panel md:w-[260px] md:border-b-0 md:border-r">
      <div className="flex h-14 shrink-0 items-center gap-2 border-b border-border px-4">
        <span className="h-2 w-2 rounded-full bg-foreground" aria-hidden />
        <span className="text-sm font-semibold tracking-tight text-foreground">Grit</span>
      </div>

      <div className="thin-scrollbar min-h-0 flex-1 overflow-y-auto p-3">
        <h2 className="px-1 pb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">Start an attack</h2>
        <p className="px-1 pb-3 text-xs leading-relaxed text-muted-foreground">
          Writes a fake attack into the demo log. Grit reads it like a real one.
        </p>
        <ul className="space-y-1.5">
          {scenarios.map((s) => {
            const cat = categoryOf(s.skill);
            const Icon = cat.icon;
            const running = busy === s.id;
            return (
              <li key={s.id}>
                <button
                  type="button"
                  disabled={disabled || busy !== null}
                  onClick={() => onStart(s.id)}
                  className="focus-ring group flex w-full items-start gap-2.5 rounded-lg border border-border bg-elevated px-3 py-2.5 text-left transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Icon className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden />
                  <span className="min-w-0 flex-1">
                    <span className="block text-xs font-medium leading-snug text-foreground">{s.title}</span>
                    <span className="mt-0.5 block text-[11px] text-muted-foreground">
                      {cat.label} · <span className="whitespace-nowrap">level {s.difficulty}</span>
                    </span>
                  </span>
                  {running ? (
                    <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-muted-foreground" aria-label="Running" />
                  ) : (
                    <Play className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden />
                  )}
                </button>
              </li>
            );
          })}
          {scenarios.length === 0 && <li className="px-1 text-xs text-muted-foreground">Loading scenarios…</li>}
        </ul>
      </div>

      <div className="flex shrink-0 gap-1 border-t border-border p-2">
        <Link href="/" className="focus-ring flex flex-1 items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground">
          <MessageSquare className="h-4 w-4" aria-hidden />
          Chat
        </Link>
        <button
          type="button"
          onClick={onToggleTheme}
          aria-label="Switch between light and dark theme"
          className="focus-ring rounded-lg px-3 py-2 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          {/* The icon follows the <html class="dark"> switch through CSS, so no state is needed. */}
          <Sun className="hidden h-4 w-4 dark:block" aria-hidden />
          <Moon className="h-4 w-4 dark:hidden" aria-hidden />
        </button>
      </div>
    </aside>
  );
}
