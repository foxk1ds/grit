'use client';

// Stage 2 page: incidents appear here by themselves. Plain on purpose; Stage 3 builds the real screen.
// All log text is rendered as React text children (escaped), never as HTML.
import { useEffect, useRef, useState } from 'react';

interface Incident {
  id: string;
  rev: number;
  category: string;
  source_ip: string;
  target_user: string;
  count: number;
  first_seen: number;
  last_seen: number;
  severity: number;
  lines: string[];
}
interface ScenarioButton { id: string; title: string; skill: string }
interface Health { grit_alive: boolean; log_path: string }

const SEVERITY = ['INFO', 'WARNING', 'CRITICAL'];
const SEVERITY_STYLE = ['border-sky-400 text-sky-300', 'border-amber-400 text-amber-300', 'border-red-400 text-red-300'];
const clock = (s: number) => new Date(s * 1000).toLocaleTimeString();

export default function MentorPage() {
  const [incidents, setIncidents] = useState<Map<string, Incident>>(new Map());
  const [health, setHealth] = useState<Health | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioButton[]>([]);
  const [streamUp, setStreamUp] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const loaded = useRef(false);

  // Live incidents.
  useEffect(() => {
    const es = new EventSource('/api/incidents/stream');
    es.onopen = () => setStreamUp(true);
    es.onerror = () => setStreamUp(false); // the browser reconnects by itself
    es.addEventListener('incident', (ev) => {
      const inc = JSON.parse((ev as MessageEvent<string>).data) as Incident;
      setIncidents((prev) => new Map(prev).set(inc.id, inc));
    });
    return () => es.close();
  }, []);

  // Grit watcher status, every 2 s.
  useEffect(() => {
    let stop = false;
    async function poll() {
      try {
        const r = await fetch('/api/health', { cache: 'no-store' });
        const body = await r.json();
        if (stop) return;
        if (r.ok) { setHealth(body as Health); setProblem(null); }
        else setProblem(body?.error?.message ?? 'The server could not read the database.');
      } catch {
        if (!stop) setProblem('Cannot reach the web server.');
      }
      loaded.current = true;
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
    try {
      const r = await fetch('/api/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scenario_id: id }) });
      if (!r.ok) setProblem((await r.json())?.error?.message ?? 'Could not start the attack.');
    } catch {
      setProblem('Cannot reach the web server.');
    } finally {
      setBusy(null);
    }
  }

  const list = [...incidents.values()].sort((a, b) => b.rev - a.rev);

  return (
    <main className="min-h-screen bg-neutral-950 p-6 text-neutral-100">
      <h1 className="text-2xl font-semibold">Grit: incidents</h1>
      <p className="mt-1 text-sm text-neutral-400" role="status">
        Watcher:{' '}
        {problem ? 'unknown' : !health ? 'checking…' : health.grit_alive ? 'online' : 'OFFLINE (start Grit)'}
        {' · '}Live feed: {streamUp ? 'connected' : 'reconnecting…'}
        {health ? ` · Log: ${health.log_path}` : ''}
      </p>
      {problem && <p className="mt-3 rounded border border-red-400 p-3 text-red-300" role="alert">{problem}</p>}

      <div className="mt-4 flex flex-wrap gap-2">
        {scenarios.map((s) => (
          <button key={s.id} type="button" disabled={busy !== null || !!problem}
            onClick={() => void start(s.id)}
            className="rounded border border-neutral-500 px-3 py-2 text-sm hover:bg-neutral-800 disabled:opacity-50">
            {busy === s.id ? 'Starting…' : `Start attack: ${s.title}`}
          </button>
        ))}
      </div>

      {list.length === 0 && !problem && (
        <p className="mt-8 text-neutral-400">No incidents yet. Press a Start attack button.</p>
      )}

      <ul className="mt-6 space-y-4" aria-live="polite">
        {list.map((inc) => (
          <li key={inc.id} className={`rounded border-l-4 bg-neutral-900 p-4 ${SEVERITY_STYLE[inc.severity] ?? SEVERITY_STYLE[0]}`}>
            <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
              <strong>{SEVERITY[inc.severity] ?? 'INFO'}</strong>
              <span className="text-neutral-100">{inc.category}</span>
              <span className="text-neutral-300">from {inc.source_ip}</span>
              <span className="text-neutral-300">user {inc.target_user}</span>
              <span className="text-neutral-300">{inc.count} attempt{inc.count === 1 ? '' : 's'}</span>
              <span className="text-neutral-500">{clock(inc.first_seen)} – {clock(inc.last_seen)}</span>
            </div>
            <ol className="mt-3 space-y-1 font-mono text-xs text-neutral-200">
              {inc.lines.map((l, i) => (
                <li key={i}><span className="mr-2 text-neutral-500">{i + 1}</span>{l}</li>
              ))}
            </ol>
          </li>
        ))}
      </ul>
    </main>
  );
}
