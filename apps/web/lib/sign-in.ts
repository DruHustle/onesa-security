// Pure sign-in URL helpers shared by the BFF, pages and tests. No secrets or SDK state.

// Onesa Identity's step-up Action requires a fresh second factor when this
// standard OpenID PAPE value is requested (onesa-identity auth0/step-up.cjs).
export const MFA_ACR = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
export const registrationReviewPath = "/?registration=review";

export type AccessRequirement = "mfa" | "signin";

// Only same-site absolute paths may be resumed after sign-in.
export function safeReturnPath(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/";
  try {
    const url = new URL(value, "https://security.invalid");
    return url.origin === "https://security.invalid" ? url.pathname + url.search + url.hash : "/";
  } catch {
    return "/";
  }
}

export function signInPath(returnTo: string, options: {mfa?: boolean} = {}) {
  const params = new URLSearchParams({returnTo: safeReturnPath(returnTo)});
  if (options.mfa) params.set("acr_values", MFA_ACR);
  return "/auth/login?" + params;
}

export function requirementPath(requirement: AccessRequirement, returnTo: string) {
  return signInPath(returnTo, {mfa: requirement === "mfa"});
}

export function callbackResumePath({failed, oauthCode, returnTo, base}: {
  failed: boolean; oauthCode?: string; returnTo?: string; base: URL;
}) {
  if (failed) {
    if (returnTo === registrationReviewPath) return registrationReviewPath;
    // Onesa Identity denies the login when the account has no Security grant
    // or a required factor was not completed.
    return oauthCode === "access_denied" ? "/?sign-in=denied" : "/?sign-in=retry";
  }
  const resumed = new URL(returnTo || "/", base);
  return resumed.origin === base.origin ? resumed.pathname + resumed.search + resumed.hash : "/";
}

// The SDK calls onCallback with an empty context when the sign-in transaction
// cookie is missing or expired (stale tab, back button, another browser). Fall
// back to the configured origin so the user lands on a page that explains what
// to do instead of a bare error. Only an http(s) origin is accepted.
export function callbackBase(contextBase: string | undefined, configured: string | undefined): URL | null {
  for (const candidate of [contextBase, configured?.split(",")[0]]) {
    const value = candidate?.trim();
    if (!value) continue;
    try {
      const url = new URL(value);
      if (url.protocol === "https:" || url.protocol === "http:") return new URL(url.origin);
    } catch {
      // try the next candidate
    }
  }
  return null;
}
