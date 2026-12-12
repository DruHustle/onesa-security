import {NextRequest, NextResponse} from "next/server";
import {auth0} from "../../../lib/auth0";
import {ENDED_SESSION_COOKIE, ENDED_SESSION_SECONDS, endedSessionMarker} from "../../../lib/ended-session";
import {SIGNED_OUT_COOKIE, SIGNED_OUT_SECONDS} from "../../../lib/sign-in";

export const dynamic = "force-dynamic";

// Marks the browser for a one-off "You have signed out" notice, records which session ended
// (as a one-way fingerprint) so a late response cannot bring it back, then hands over to the
// identity SDK's sign-out. Neither cookie carries identity or session data.
export async function GET(request: NextRequest) {
  const response = new NextResponse(null, {status: 303, headers: {Location: "/auth/logout", "Cache-Control": "no-store"}});
  const secure = request.nextUrl.protocol === "https:";
  response.cookies.set(SIGNED_OUT_COOKIE, "1", {httpOnly: true, sameSite: "lax", path: "/", maxAge: SIGNED_OUT_SECONDS, secure});
  let marker: string | null = null;
  try {
    marker = await endedSessionMarker(await auth0.getSession(request));
  } catch {
    marker = null; // An unreadable session has nothing to protect; sign-out still proceeds.
  }
  if (marker) response.cookies.set(ENDED_SESSION_COOKIE, marker, {httpOnly: true, sameSite: "lax", path: "/", maxAge: ENDED_SESSION_SECONDS, secure});
  return response;
}
