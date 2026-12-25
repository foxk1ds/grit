// Server-Sent Events for incidents. The server asks the database "anything with rev > cursor?"
// a few times a second. Grit makes rev grow on every change, so the cursor is all a reconnecting
// browser needs (Last-Event-ID).
import type { DatabaseSync } from 'node:sqlite';
import { incidentsSince, snapshotCursor } from './db.ts';

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
  });

export interface StreamOptions {
  pollMs?: number;
  keepAliveMs?: number;
  snapshotSize?: number;
}

// Yields ready-to-send SSE text. Stops when `signal` aborts.
// cursor === undefined: first connection, start from the `snapshotSize` most recently changed incidents.
export async function* incidentEvents(
  db: DatabaseSync,
  cursor: number | undefined,
  signal: AbortSignal,
  opts: StreamOptions = {},
): AsyncGenerator<string> {
  const { pollMs = 500, keepAliveMs = 15000, snapshotSize = 50 } = opts;
  let last = cursor ?? snapshotCursor(db, snapshotSize);
  let quietFor = 0;
  yield 'retry: 1000\n\n';
  while (!signal.aborted) {
    const batch = incidentsSince(db, last);
    for (const inc of batch) {
      last = inc.rev;
      yield `id: ${inc.rev}\nevent: incident\ndata: ${JSON.stringify(inc)}\n\n`;
    }
    if (batch.length > 0) { quietFor = 0; continue; } // there may be more
    await sleep(pollMs, signal);
    quietFor += pollMs;
    if (quietFor >= keepAliveMs) { quietFor = 0; yield ': keepalive\n\n'; }
  }
}

// Last-Event-ID header or ?after= value: a non-negative integer, otherwise undefined.
export function parseCursor(value: string | null): number | undefined {
  if (value === null || !/^\d{1,15}$/.test(value)) return undefined;
  return Number(value);
}
