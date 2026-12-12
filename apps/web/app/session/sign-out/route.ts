import {NextRequest, NextResponse} from "next/server";
import {SIGNED_OUT_COOKIE, SIGNED_OUT_SECONDS} from "../../../lib/sign-in";

export const dynamic = "force-dynamic";

// Marks the browser for a one-off "You have signed out" notice, then hands over to
// the identity SDK's sign-out. The cookie carries no identity or session data.
export function GET(request: NextRequest) {
  const response = new NextResponse(null, {status: 303, headers: {Location: "/auth/logout", "Cache-Control": "no-store"}});
  response.cookies.set(SIGNED_OUT_COOKIE, "1", {
    httpOnly: true, sameSite: "lax", path: "/", maxAge: SIGNED_OUT_SECONDS,
    secure: request.nextUrl.protocol === "https:",
  });
  return response;
}
