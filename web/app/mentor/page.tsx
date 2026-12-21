'use client';

// The one demo screen: Grit status, attack buttons, live incidents, and the mentor panel (Stage 4).
// All log text is rendered as React text children (escaped), never as HTML.
import { useEffect, useMemo, useState } from 'react';
import { Radio, ShieldCheck, TriangleAlert } from 'lucide-react';
import type { Health, Incident } from '@/lib/mentor/db';
import { loadSettings, saveSettings } from '@/lib/storage';
import AttackSidebar, { type ScenarioButton } from '@/components/mentor/AttackSidebar';
import IncidentCard from '@/components/mentor/IncidentCard';
import MentorPanel from '@/components/mentor/MentorPanel';

export default function MentorPage() {
  const [incidents, setIncidents] = useState<Map<string, Incident>>(new Map());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioButton[]>([]);
  const [streamUp, setStreamUp] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [attackError, setAttackError] = useState<string | null>(null);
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
  const selected = (selectedId && incidents.get(selectedId)) || null;
  const critical = list.filter((i) => i.severity === 2).length;
  const online = !problem && health?.grit_alive === true;
  const offline = problem !== null || health?.grit_alive === false;

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-app md:flex-row md:overflow-hidden">
      <AttackSidebar scenarios={scenarios} busy={busy} disabled={!online} onStart={(id) => void start(id)} onToggleTheme={toggleTheme} />

      <main className="flex min-w-0 flex-1 flex-col md:min-h-0">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-border px-4">
          <h1 className="text-sm font-semibold text-foreground">Incidents</h1>
          <span className="pill">{list.length} total{critical ? ` · ${critical} critical` : ''}</span>
          <div className="ml-auto flex items-center gap-3 text-[11px]" role="status" aria-live="polite">
            <span className="hidden items-center gap-1.5 text-muted-foreground sm:flex" title="Live feed from the web server">
              <Radio className={`h-3.5 w-3.5 ${streamUp ? '' : 'animate-pulse'}`} aria-hidden />
              {streamUp ? 'Live' : 'Reconnecting…'}
            </span>
            <span
              className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
                online ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : offline ? 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
                    : 'border-border text-muted-foreground'
              }`}
              title={health ? `Watching ${health.log_path}` : undefined}
            >
              <span className={`h-2 w-2 rounded-full ${online ? 'bg-emerald-500' : offline ? 'bg-red-500' : 'animate-pulse bg-zinc-400'}`} aria-hidden />
              {online ? 'Grit online' : offline ? 'Grit offline' : 'Checking…'}
            </span>
          </div>
        </header>

        <div className="flex flex-1 flex-col md:min-h-0 md:overflow-y-auto lg:flex-row lg:overflow-hidden">
          <div className="thin-scrollbar p-4 lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
            {offline && (
              <div role="alert" className="mb-4 flex gap-3 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-800 dark:text-red-200">
                <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                <div>
                  <p className="font-medium">{problem ? 'Something is wrong' : 'Grit is not running'}</p>
                  <p className="mt-0.5 text-xs opacity-90">{problem ?? 'Attacks will not be detected. Start everything with: npm run app'}</p>
                </div>
              </div>
            )}

            {attackError && (
              <div role="alert" className="mb-4 flex gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-200">
                <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                <p>The attack did not start: {attackError}</p>
              </div>
            )}

            {list.length === 0 ? (
              <div className="flex h-full min-h-[240px] flex-col items-center justify-center text-center">
                <ShieldCheck className="h-8 w-8 text-muted-foreground" aria-hidden />
                <p className="mt-3 text-sm font-medium text-foreground">No incidents yet</p>
                <p className="mt-1 max-w-xs text-xs text-muted-foreground">Press an attack button. Grit will spot it in the log and it will appear here.</p>
              </div>
            ) : (
              <ul className="space-y-2" aria-label="Incidents, newest first">
                {list.map((inc) => (
                  <IncidentCard key={inc.id} incident={inc} selected={inc.id === selectedId} onSelect={setSelectedId} />
                ))}
              </ul>
            )}
          </div>

          <MentorPanel incident={selected} />
        </div>
      </main>
    </div>
  );
}
