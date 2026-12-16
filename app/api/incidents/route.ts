import { getDb, listIncidents, DbUnavailableError } from '@/lib/mentor/db';
import { errorResponse, forbidden, infoOf, isAllowedRequest } from '@/lib/mentor/security';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  if (!isAllowedRequest(infoOf(req))) return forbidden();
  const raw = new URL(req.url).searchParams.get('limit');
  let limit = 50;
  if (raw !== null) {
    if (!/^\d{1,3}$/.test(raw) || Number(raw) < 1 || Number(raw) > 200) {
      return errorResponse('BAD_REQUEST', '`limit` must be a whole number from 1 to 200.', 400);
    }
    limit = Number(raw);
  }
  try {
    return Response.json({ incidents: listIncidents(getDb(), limit) });
  } catch (e) {
    if (e instanceof DbUnavailableError) return errorResponse(e.code, e.message, 503);
    throw e;
  }
}
