import { getDb, DbUnavailableError } from '@/lib/mentor/db';
import { errorResponse, forbidden, infoOf, isAllowedRequest } from '@/lib/mentor/security';
import { incidentEvents, parseCursor } from '@/lib/mentor/stream';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  if (!isAllowedRequest(infoOf(req))) return forbidden();
  let db;
  try {
    db = getDb();
  } catch (e) {
    if (e instanceof DbUnavailableError) return errorResponse(e.code, e.message, 503);
    throw e;
  }
  const cursor = parseCursor(req.headers.get('last-event-id')) ?? parseCursor(new URL(req.url).searchParams.get('after'));
  const encoder = new TextEncoder();
  const events = incidentEvents(db, cursor, req.signal);
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const next = await events.next();
        if (next.done) controller.close();
        else controller.enqueue(encoder.encode(next.value));
      } catch {
        controller.close(); // database went away: the browser reconnects after 1 s
      }
    },
    cancel() {
      void events.return(undefined);
    },
  });
  return new Response(body, {
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    },
  });
}
