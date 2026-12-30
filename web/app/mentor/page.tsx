'use client';

// The one demo screen: Grit status, attack buttons, the incident list, and the open incident.
// All log text is rendered as React text children (escaped), never as HTML.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Moon, Sun, TriangleAlert } from 'lucide-react';
import type { Health, Incident } from '@/lib/mentor/db';
import { loadSettings, saveSettings } from '@/lib/storage';
import AttackSidebar, { type ScenarioButton } from '@/components/mentor/AttackSidebar';
import IncidentDetail from '@/components/mentor/IncidentDetail';
import IncidentRow from '@/components/mentor/IncidentRow';

export default function MentorPage() {
  const [incidents, setIncidents] = useState<Map<string, Incident>>(new Map());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioButton[]>([]);
  const [streamUp, setStreamUp] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [attackError, setAttackError] = useState<string | null>(null);
  const detailRef = useRef<HTMLDivElement>(null);

  function toggleTheme() {
    const next = !document.documentElement.classList.contains('dark');
    document.documentElement.classList.toggle('dark', next);
    document.documentElement.style.colorScheme = next ? 'dark' : 'light';
    saveSettings({ ...loadSettings(), theme: next ? 'dark' : 'light' }); // shared with the chat page
  }

  // Live incidents.
  useEffect(() => {
    let es: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let lastRev = 0;
    const connect = () => {
      es = new EventSource(lastRev ? `/api/incidents/stream?after=${lastRev}` : '/api/incidents/stream');
      es.onopen = () => setStreamUp(true);
      es.onerror = () => {
        setStreamUp(false);
        // The browser retries network errors by itself, but gives up for good on an error
        // response (503 while the database is missing). Then open a new stream ourselves.
        if (es?.readyState === EventSource.CLOSED) { es.close(); retry = setTimeout(connect, 2000); }
      };
      es.addEventListener('incident', (ev) => {
        const inc = JSON.parse((ev as MessageEvent<string>).data) as Incident;
        lastRev = Math.max(lastRev, inc.rev);
        setIncidents((prev) => new Map(prev).set(inc.id, inc));
      });
    };
    connect();
    return () => { clearTimeout(retry); es?.close(); };
  }, []);

  // Grit watcher status, every 2 s.
  useEffect(() => {
    let stop = false;
    async function poll() {
      try {
        const r = await fetch('/api/health', { cache: 'no-store' });
        const body = await r.json();
        if (stop) return;
        if (r.ok) {
          const h = body as Health;
          // Keep the old object when nothing changed, so the page does not re-render every 2 s.
          setHealth((p) => (p && p.grit_alive === h.grit_alive && p.log_path === h.log_path ? p : h));
          setProblem(null);
        }
        else { setHealth(null); setProblem(body?.error?.message ?? 'The server could not read the database.'); }
      } catch {
        if (!stop) { setHealth(null); setProblem('Cannot reach the web server. Is the app still running?'); }
      }
    }
    void poll();
    const t = setInterval(poll, 2000);
    return () => { stop = true; clearInterval(t); };
  }, []);

  useEffect(() => {
    fetch('/api/scenarios').then((r) => r.json()).then((b) => setScenarios(b.scenarios ?? [])).catch(() => {});
  }, []);

  async function start(id: string) {
    setBusy(id);
    setSelectedId(null); // open the new incident as soon as it arrives
    setAttackError(null);
    try {
      const r = await fetch('/api/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scenario_id: id }) });
      if (!r.ok) setAttackError((await r.json())?.error?.message ?? 'Could not start the attack.');
    } catch {
      setAttackError('Cannot reach the web server.');
    } finally {
      setBusy(null);
    }
  }

  const list = useMemo(() => [...incidents.values()].sort((a, b) => b.rev - a.rev), [incidents]);
  // Until the student picks one, the newest incident is open (on wide screens, where both columns fit).
  const picked = (selectedId && incidents.get(selectedId)) || null;
  const shown = picked ?? list[0] ?? null;
  const critical = list.filter((i) => i.severity === 2).length;
  const online = !problem && health?.grit_alive === true;
  const offline = problem !== null || health?.grit_alive === false;
  const status = offline ? 'Grit offline' : !online ? 'Checking…' : streamUp ? `Watching ${health?.log_path.split('/').pop()}` : 'Reconnecting…';

  // Narrow screens show the list or the incident, not both: bring the opened one to the top.
  useEffect(() => {
    if (selectedId && window.matchMedia('(max-width: 1023px)').matches) detailRef.current?.scrollIntoView();
  }, [selectedId]);

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-app md:flex-row md:overflow-hidden">
      <AttackSidebar scenarios={scenarios} busy={busy} disabled={!online} onStart={(id) => void start(id)} />

      <main className="flex min-w-0 flex-1 flex-col md:min-h-0">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-border pl-4 pr-2">
          <h1 className="text-base font-semibold text-foreground">Incidents</h1>
          {list.length > 0 && (
            <span className="text-[13px] tabular-nums text-muted-foreground">
              {list.length}{critical > 0 && `, ${critical} critical`}
            </span>
          )}
          <span role="status" title={health ? `Watching ${health.log_path}` : undefined} className={`ml-auto flex min-w-0 items-center gap-2 text-[13px] ${offline ? 'font-medium text-red-700 dark:text-red-300' : 'text-muted-foreground'}`}>
            <span aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${offline ? 'bg-red-500' : online && streamUp ? 'bg-emerald-500' : 'animate-pulse bg-zinc-400'}`} />
            <span className="truncate">{status}</span>
          </span>
          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Switch between light and dark theme"
            className="focus-ring flex h-11 w-11 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground md:h-9 md:w-9"
          >
            {/* The icon follows the <html class="dark"> switch through CSS, so no state is needed. */}
            <Sun className="hidden h-4 w-4 dark:block" aria-hidden />
            <Moon className="h-4 w-4 dark:hidden" aria-hidden />
          </button>
        </header>

        {offline && (
          <Notice tone="red" title={problem ? 'Something is wrong' : 'Grit is not running'}>
            {problem ?? 'Attacks will not be detected. Start everything with: npm run app'}
          </Notice>
        )}
        {attackError && <Notice tone="amber" title="The attack did not start">{attackError}</Notice>}

        {!shown ? (
          <div className="flex flex-1 flex-col items-center justify-center px-6 py-16 text-center">
            <p className="text-lg font-semibold text-foreground">No incidents yet</p>
            <p className="mt-1.5 max-w-xs text-pretty text-[15px] leading-relaxed text-muted-foreground">Start an attack. Grit finds it in the log and it opens here.</p>
          </div>
        ) : (
          <div className="flex flex-1 flex-col md:min-h-0 lg:flex-row">
            <ul aria-label="Incidents, newest first" className={`thin-scrollbar md:min-h-0 md:overflow-y-auto lg:block lg:w-72 lg:shrink-0 xl:w-80 lg:border-r lg:border-border ${picked ? 'hidden' : ''}`}>
              {list.map((inc) => (
                <IncidentRow key={inc.id} incident={inc} current={inc === shown} onSelect={setSelectedId} />
              ))}
            </ul>
            <div ref={detailRef} className={`thin-scrollbar md:min-h-0 md:overflow-y-auto lg:block lg:flex-1 ${picked ? '' : 'hidden'}`}>
              <IncidentDetail incident={shown} onBack={() => setSelectedId(null)} />
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

const TONES = {
  red: 'border-red-500/40 bg-red-500/10 text-red-800 dark:text-red-200',
  amber: 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200',
};

function Notice({ tone, title, children }: { tone: keyof typeof TONES; title: string; children: string }) {
  return (
    <div role="alert" className={`flex shrink-0 gap-3 border-b px-4 py-3 text-sm ${TONES[tone]}`}>
      <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <p className="min-w-0 [overflow-wrap:anywhere]"><span className="font-semibold">{title}.</span> {children}</p>
    </div>
  );
}
