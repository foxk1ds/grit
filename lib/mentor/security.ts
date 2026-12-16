// Request checks for every /api route. The app is for one person on one machine:
// it must only talk to pages served by itself on 127.0.0.1 / localhost.

const LOCAL_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i;

export interface RequestInfo {
  method: string;
  host: string | null;
  origin: string | null;
  secFetchSite: string | null;
}

export function infoOf(req: Request): RequestInfo {
  return {
    method: req.method.toUpperCase(),
    host: req.headers.get('host'),
    origin: req.headers.get('origin'),
    secFetchSite: req.headers.get('sec-fetch-site'),
  };
}

// True if the request may be served.
//  - Host must be a local name, which also stops DNS-rebinding pages.
//  - Anything that changes state (not GET/HEAD) must carry an Origin equal to the Host.
//  - If a browser says the request is cross-site, refuse.
export function isAllowedRequest(info: RequestInfo): boolean {
  if (!info.host || !LOCAL_HOST.test(info.host)) return false;
  if (info.secFetchSite && info.secFetchSite !== 'same-origin' && info.secFetchSite !== 'none') return false;
  const changesState = info.method !== 'GET' && info.method !== 'HEAD';
  if (info.origin !== null || changesState) {
    if (!info.origin) return false;
    let originHost: string;
    try {
      originHost = new URL(info.origin).host;
    } catch {
      return false;
    }
    if (originHost.toLowerCase() !== info.host.toLowerCase()) return false;
  }
  return true;
}

export function errorResponse(code: string, message: string, status: number): Response {
  return Response.json({ error: { code, message } }, { status });
}

export function forbidden(): Response {
  return errorResponse('FORBIDDEN', 'Requests are accepted only from this app on 127.0.0.1.', 403);
}
