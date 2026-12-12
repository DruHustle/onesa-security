// Sign-out must stick. The identity SDK re-writes the session cookie on every response (rolling
// sessions), so a request that was already in flight when the member signed out (a link prefetch,
// a page refresh) can answer late and bring the ended session back. Sign-out records which session
// ended; the proxy drops that session wherever it reappears. A new sign-in is a new session and is
// unaffected.
export const ENDED_SESSION_COOKIE = "onesa_security_ended_session";
export const ENDED_SESSION_SECONDS = 600;

const SESSION_COOKIE = /^__session(__\d+)?$/;

/** The identity SDK's session cookie, or one of its chunks. */
export function isSessionCookie(name: string) {
  return SESSION_COOKIE.test(name);
}

type SessionIdentity = {user?: {sub?: unknown}; internal?: {sid?: unknown; createdAt?: unknown}} | null | undefined;

/** A one-way fingerprint of a session, so the marker cookie never carries a session or user ID. */
export async function endedSessionMarker(session: SessionIdentity): Promise<string | null> {
  const sid = typeof session?.internal?.sid === "string" ? session.internal.sid : "";
  const sub = typeof session?.user?.sub === "string" ? session.user.sub : "";
  const created = typeof session?.internal?.createdAt === "number" ? session.internal.createdAt : 0;
  // The provider's session ID is stable across token refreshes; without one, the sign-in time is.
  const key = sid ? "sid:" + sid : sub && created ? `sub:${sub}:${created}` : "";
  if (!key) return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("onesa-security:ended-session:" + key));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

/** The request's Cookie header without the identity SDK's session cookies. */
export function withoutSessionCookies(header: string | null | undefined): string {
  return (header ?? "").split(";").map(part => part.trim())
    .filter(part => part && !isSessionCookie(part.split("=", 1)[0]))
    .join("; ");
}
