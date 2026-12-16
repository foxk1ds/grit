import { getDb, health, DbUnavailableError } from '@/lib/mentor/db';
import { errorResponse, forbidden, infoOf, isAllowedRequest } from '@/lib/mentor/security';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  if (!isAllowedRequest(infoOf(req))) return forbidden();
  try {
    return Response.json(health(getDb(), Date.now()));
  } catch (e) {
    if (e instanceof DbUnavailableError) return errorResponse(e.code, e.message, 503);
    throw e;
  }
}
