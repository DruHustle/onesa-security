import {NextRequest, NextResponse} from "next/server";
import {safeReturnPath} from "../../../lib/sign-in";

export const dynamic = "force-dynamic";

// Landing point of a silent renewal, whether it worked or not: continue to the
// page (same-site paths only). If the renewal failed, the page sees the renewal
// guard and offers "Sign in again". Relative Location keeps the browser's origin.
export function GET(request: NextRequest) {
  const to = safeReturnPath(request.nextUrl.searchParams.get("to"));
  return new NextResponse(null, {status: 303, headers: {Location: to, "Cache-Control": "no-store"}});
}
