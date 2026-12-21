import { getDb, insertSimulationRun, logPath, DbUnavailableError } from '@/lib/mentor/db';
import { errorResponse, forbidden, infoOf, isAllowedRequest } from '@/lib/mentor/security';
import { findScenario, renderLines } from '@/lib/mentor/scenarios';
import { appendLines } from '@/lib/mentor/simulate';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  if (!isAllowedRequest(infoOf(req))) return forbidden();

  const text = await req.text();
  if (text.length > 1024) return errorResponse('BAD_REQUEST', 'Request body too large.', 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return errorResponse('BAD_REQUEST', 'Body must be JSON.', 400);
  }
  const id = typeof body === 'object' && body !== null ? (body as Record<string, unknown>).scenario_id : undefined;
  const scenario = findScenario(id);
  if (!scenario) return errorResponse('UNKNOWN_SCENARIO', '`scenario_id` must be one of the listed scenarios.', 400);

  let runId: number;
  try {
    runId = insertSimulationRun(getDb(), scenario.id, Math.floor(Date.now() / 1000));
  } catch (e) {
    if (e instanceof DbUnavailableError) return errorResponse(e.code, e.message, 503);
    throw e;
  }
  await appendLines(logPath(), renderLines(scenario, new Date()), scenario.delay_ms);
  return Response.json({ run_id: runId, scenario_id: scenario.id, lines_written: scenario.lines.length });
}
