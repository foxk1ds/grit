import { loadScenarios } from '@/lib/mentor/scenarios';
import { forbidden, infoOf, isAllowedRequest } from '@/lib/mentor/security';

export const dynamic = 'force-dynamic';

// Only what the browser needs to show a button. Never the log lines or the answers.
export async function GET(req: Request) {
  if (!isAllowedRequest(infoOf(req))) return forbidden();
  return Response.json({
    scenarios: loadScenarios().map((s) => ({ id: s.id, title: s.title, skill: s.skill, difficulty: s.difficulty })),
  });
}
