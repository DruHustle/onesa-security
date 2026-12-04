import {NextResponse} from "next/server";
import {identityConfigured} from "../../../lib/auth0";
import {readSecurityApiConfig} from "../../../lib/api-config";

const headers = {"Cache-Control": "no-store, private"} as const;

// Readiness is separate from healthz: a built page is NOT a functional product.
// Never expose internal URLs, secrets, credentials, or database diagnostics.
export async function GET() {
  const config = readSecurityApiConfig();
  if (!identityConfigured || !config) {
    return NextResponse.json({status: "not_ready", identity: identityConfigured ? "configured" : "unconfigured", backend: "unverified"}, {status: 503, headers});
  }
  try {
    const response = await fetch(config.origin + "/readyz", {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(3000),
      headers: {"Accept": "application/json"},
    });
    if (response.ok && (await response.json()).status === "ready") {
      return NextResponse.json({status: "ready", identity: "configured", backend: "ready", authenticated_user_flow: "not_tested"}, {headers});
    }
  } catch {
    // No exception details; these might expose infrastructure paths.
  }
  return NextResponse.json({status: "not_ready", identity: "configured", backend: "unavailable"}, {status: 503, headers});
}
