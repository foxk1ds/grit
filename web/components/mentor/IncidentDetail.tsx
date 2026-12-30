'use client';

// The open incident: what happened, the facts, the log lines, and the mentor (Stage 4).
// Log text is untrusted: it is rendered only as React text (escaped), never as HTML.
import { Fragment } from 'react';
import { ArrowLeft } from 'lucide-react';
import type { Incident } from '@/lib/mentor/db';
import { categoryOf, clock, countOf, known, severityOf } from './labels';

// "Dec 31 02:08:55 demo-host " + the message. The first part repeats on every line, so it is dimmed.
const SYSLOG_PREFIX = /^\S+ +\d+ [\d:]{8} \S+ /;

function LogLine({ text }: { text: string }) {
  const prefix = SYSLOG_PREFIX.exec(text)?.[0] ?? '';
  return (
    <span className="min-w-0 [overflow-wrap:anywhere]">
      <span className="text-muted-foreground">{prefix}</span>
      {text.slice(prefix.length).split('<REDACTED>').map((part, i) => (
        <Fragment key={i}>
          {i > 0 && <mark className="rounded-sm bg-foreground px-1 text-app">&lt;REDACTED&gt;</mark>}
          {part}
        </Fragment>
      ))}
    </span>
  );
}

export default function IncidentDetail({ incident: inc, onBack }: { incident: Incident; onBack: () => void }) {
  const cat = categoryOf(inc.category);
  const sev = severityOf(inc.severity);
  const Icon = cat.icon;
  const first = clock(inc.first_seen);
  const last = clock(inc.last_seen);
  const ip = known(inc.source_ip);
  const user = known(inc.target_user);
  const facts: [string, string][] = [
    ...(ip ? [['Source address', ip] as [string, string]] : []),
    ...(user ? [[cat.userLabel, user] as [string, string]] : []),
    ['Count', countOf(inc)],
    ['Seen', first === last ? first : `${first} to ${last}`],
  ];

  return (
    <article aria-labelledby="incident-title" className="mx-auto w-full max-w-4xl px-4 py-5 sm:px-8 lg:py-8">
      <button type="button" onClick={onBack} className="focus-ring -ml-2 mb-3 flex h-11 items-center gap-2 rounded-md px-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground lg:hidden">
        <ArrowLeft className="h-4 w-4" aria-hidden />
        All incidents
      </button>

      <p className={`flex items-center gap-2 text-sm font-medium ${sev.text}`}>
        <Icon className="h-4 w-4" aria-hidden />
        {sev.label}
      </p>
      <h2 id="incident-title" className="mt-2 text-balance text-2xl font-semibold tracking-tight text-foreground">{cat.label}</h2>
      {cat.hint && <p className="mt-1.5 text-[15px] leading-relaxed text-muted-foreground">{cat.hint}</p>}

      <dl className="mt-6 flex flex-wrap gap-x-10 gap-y-4 border-y border-border py-4">
        {facts.map(([name, value]) => (
          <div key={name} className="min-w-0">
            <dt className="text-[13px] text-muted-foreground">{name}</dt>
            <dd className="mt-1 font-mono text-sm tabular-nums text-foreground [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
      </dl>

      <h3 className="mt-8 text-sm font-semibold text-foreground">
        Log lines
        {inc.count > inc.lines.length && <span className="font-normal text-muted-foreground"> (first {inc.lines.length})</span>}
      </h3>
      <ol className="mt-3 space-y-2 rounded-lg border border-border bg-panel p-4 font-mono text-[13px] leading-relaxed text-foreground">
        {inc.lines.map((line, i) => (
          <li key={i} className="flex gap-3">
            <span className="w-5 shrink-0 select-none text-right tabular-nums text-muted-foreground">{i + 1}</span>
            <LogLine text={line} />
          </li>
        ))}
      </ol>

      <h3 className="mt-8 text-sm font-semibold text-foreground">
        Questions from the mentor <span className="font-normal text-muted-foreground">(answers open in Stage 4)</span>
      </h3>
      <ol className="mt-2 divide-y divide-border text-[15px] text-foreground">
        {['What type of attack is this?', 'Which log lines prove it?', 'What is a safe first action?'].map((q, i) => (
          <li key={q} className="flex gap-3 py-2.5">
            <span className="w-5 shrink-0 text-right tabular-nums text-muted-foreground">{i + 1}</span>
            {q}
          </li>
        ))}
      </ol>
    </article>
  );
}
