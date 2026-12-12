import { NextRequest, NextResponse } from "next/server";
import { auth0 } from "./lib/auth0";
import { ENDED_SESSION_COOKIE, endedSessionMarker, isSessionCookie, withoutSessionCookies } from "./lib/ended-session";

export async function proxy(request: NextRequest) {
  if (await carriesEndedSession(request)) return dropEndedSession(request);
  return auth0.middleware(request);
}

// A session the member already signed out of, written back by a response that was in flight.
async function carriesEndedSession(request: NextRequest) {
  const ended = request.cookies.get(ENDED_SESSION_COOKIE)?.value;
  if (!ended || !request.cookies.getAll().some(cookie => isSessionCookie(cookie.name))) return false;
  try {
    return (await endedSessionMarker(await auth0.getSession(request))) === ended;
  } catch {
    return false;
  }
}

function dropEndedSession(request: NextRequest) {
  const headers = new Headers(request.headers);
  headers.set("cookie", withoutSessionCookies(request.headers.get("cookie")));
  // The identity SDK's own routes run as a signed-out request; it manages the session cookie there.
  if (request.nextUrl.pathname === "/auth" || request.nextUrl.pathname.startsWith("/auth/")) {
    return auth0.middleware(new NextRequest(request, {headers}));
  }
  const response = NextResponse.next({request: {headers}});
  const secure = request.nextUrl.protocol === "https:";
  for (const cookie of request.cookies.getAll()) {
    if (isSessionCookie(cookie.name)) response.cookies.set(cookie.name, "", {path: "/", expires: new Date(0), httpOnly: true, sameSite: "lax", secure});
  }
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"],
};
