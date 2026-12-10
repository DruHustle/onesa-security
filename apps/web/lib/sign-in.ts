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

// Portal's API issues no refresh token, so the access token ends after minutes
// while the Onesa sign-in itself (one verified code lasts 8 hours) is still valid.
// A page that finds the token ended renews once with prompt=none; this short-lived
// guard cookie stops a second attempt so a failed renewal shows "Sign in again".
export const RENEWAL_GUARD_COOKIE = "onesa_security_renewing";
export const RENEWAL_GUARD_SECONDS = 120;

export function renewalPath(returnTo: string) {
  return "/session/renew?" + new URLSearchParams({returnTo: safeReturnPath(returnTo)});
}

// Set just before sign-out so the welcome page can confirm it once.
export const SIGNED_OUT_COOKIE = "onesa_security_signed_out";
export const SIGNED_OUT_SECONDS = 60;

// A silent renewal comes back through this route, so the callback can tell it
// apart from an interactive sign-in by its return path alone.
export const RENEWAL_RESUME_PATH = "/session/resume";

export function renewalResumePath(page: string) {
  return RENEWAL_RESUME_PATH + "?" + new URLSearchParams({to: safeReturnPath(page)});
}

export function silentSignInPath(returnTo: string) {
  return "/auth/login?" + new URLSearchParams({prompt: "none", returnTo: renewalResumePath(returnTo)});
}

// OIDC errors that only mean "a silent sign-in needs the user": not a refusal.
const silentSignInFailures = new Set(["login_required", "interaction_required", "consent_required", "account_selection_required"]);

function sameSitePath(returnTo: string | undefined, base: URL) {
  const resumed = new URL(returnTo || "/", base);
  return resumed.origin === base.origin ? resumed.pathname + resumed.search + resumed.hash : "/";
}

function isRenewalReturn(path: string) {
  return path === RENEWAL_RESUME_PATH || path.startsWith(RENEWAL_RESUME_PATH + "?");
}

export function callbackResumePath({failed, oauthCode, returnTo, base}: {
  failed: boolean; oauthCode?: string; returnTo?: string; base: URL;
}) {
  if (failed) {
    if (returnTo === registrationReviewPath) return registrationReviewPath;
    // Any failed silent renewal goes back to the page, which then offers "Sign in
    // again" (the renewal guard prevents another attempt). That includes
    // access_denied: Identity's Action can only deny during prompt=none, for
    // example once the 8-hour verification window has ended. A user who really
    // lacks access is denied again at the interactive sign-in and sees why.
    const resumed = sameSitePath(returnTo, base);
    if (isRenewalReturn(resumed)) return resumed;
    if (oauthCode && silentSignInFailures.has(oauthCode)) return resumed;
    // Onesa Identity denies the login when the account has no Security grant
    // or a required factor was not completed.
    return oauthCode === "access_denied" ? "/?sign-in=denied" : "/?sign-in=retry";
  }
  return sameSitePath(returnTo, base);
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
