import {NextRequest, NextResponse} from "next/server";
import {identityConfigured} from "../../../lib/auth0";
import {RENEWAL_GUARD_COOKIE, RENEWAL_GUARD_SECONDS, silentSignInPath} from "../../../lib/sign-in";

export const dynamic = "force-dynamic";

// A relative Location keeps the browser on the exact origin it is using, so the
// sign-in transaction cookie and the callback share one host.
function seeOther(location: string) {
  return new NextResponse(null, {status: 303, headers: {Location: location, "Cache-Control": "no-store"}});
}

// Starts one silent (prompt=none) renewal and marks it with a short-lived guard
// cookie. It only ever redirects to this site's own sign-in route.
export function GET(request: NextRequest) {
  if (!identityConfigured) return seeOther("/?sign-in=unavailable");
  const response = seeOther(silentSignInPath(request.nextUrl.searchParams.get("returnTo") ?? "/"));
  response.cookies.set(RENEWAL_GUARD_COOKIE, "1", {
    httpOnly: true, sameSite: "lax", path: "/", maxAge: RENEWAL_GUARD_SECONDS,
    secure: request.nextUrl.protocol === "https:",
  });
  return response;
}
