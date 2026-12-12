import { Auth0Client } from "@auth0/nextjs-auth0/server";
import { NextRequest, NextResponse } from "next/server";
import { callbackBase, callbackResumePath } from "./sign-in";

// No mock identity, browser fallback token, or insecure development credentials are allowed.
// A missing or incomplete production configuration must fail closed without crashing
// the public informational landing page or the deployment liveness endpoint.
const identitySettings = ["AUTH0_DOMAIN", "AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET", "AUTH0_SECRET", "APP_BASE_URL"] as const;
const identityPresent = identitySettings.every(key => Boolean(process.env[key]?.trim()));

function createClient() {
  if (!identityPresent) return null;
  try {
    return new Auth0Client({
      authorizationParameters: {
        audience: process.env.OIDC_AUDIENCE ?? "https://security-api.onesa.eu",
        scope: "openid profile email offline_access",
      },
      async onCallback(error, context) {
        const base = callbackBase(context.appBaseUrl, process.env.APP_BASE_URL);
        if (!base) return NextResponse.json({error: "Start sign-in again from Onesa Security."}, {status: 400});
        const oauthCode = (error?.cause as {code?: unknown} | undefined)?.code;
        return NextResponse.redirect(new URL(callbackResumePath({
          failed: Boolean(error),
          oauthCode: typeof oauthCode === "string" ? oauthCode : undefined,
          returnTo: context.returnTo,
          base,
        }), base));
      },
    });
  } catch (error) {
    // A malformed value (for example a URL in AUTH0_DOMAIN) must not take the whole
    // site down. Report only the SDK error class, never configuration values.
    console.error("Onesa Security sign-in is misconfigured:", (error as Error)?.name ?? "unknown error");
    return null;
  }
}

const client = createClient();
export const identityConfigured = client !== null;
export { registrationReviewPath } from "./sign-in";

function prefersHtml(request: NextRequest) {
  return (request.headers.get("accept") ?? "").includes("text/html");
}

export const auth0 = {
  async getSession(request?: NextRequest) {
    if (!client) return null;
    return request ? client.getSession(request) : client.getSession();
  },
  async getAccessToken() {
    if (!client) throw new Error("Onesa Security identity is not configured");
    return client.getAccessToken();
  },
  async middleware(request: NextRequest) {
    if (client) return client.middleware(request);
    if (request.nextUrl.pathname === "/auth" || request.nextUrl.pathname.startsWith("/auth/")) {
      // Never start or complete a session. Browsers return to the explanation page;
      // scripts and probes get an explicit machine-readable refusal.
      if (prefersHtml(request)) {
        return NextResponse.redirect(new URL("/?sign-in=unavailable", request.nextUrl), {
          status: 303,
          headers: {"Cache-Control": "no-store"},
        });
      }
      return NextResponse.json({error: "Onesa Security sign-in is not configured"}, {
        status: 503,
        headers: {"Cache-Control": "no-store"},
      });
    }
    return NextResponse.next();
  },
};
