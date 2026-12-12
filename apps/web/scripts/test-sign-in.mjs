import assert from "node:assert/strict";
import test from "node:test";
import {MFA_ACR, callbackBase, callbackResumePath, renewalPath, renewalResumePath, silentSignInPath, registrationReviewPath, requirementPath, safeReturnPath, signInPath} from "../lib/sign-in.ts";
import {describeApiFailure} from "../lib/api-errors.ts";
import {formatUtc, plural} from "../lib/format.ts";
import {EVIDENCE_PATTERN} from "../lib/validation.ts";
import {endedSessionMarker, isSessionCookie, withoutSessionCookies} from "../lib/ended-session.ts";

const base = new URL("https://security.onesa.eu");

test("only same-site paths are resumed after sign-in", () => {
  for (const [input, expected] of [
    ["/vulnerabilities", "/vulnerabilities"], ["/?x=1#y", "/?x=1#y"],
    ["//evil.example/x", "/"], ["https://evil.example/", "/"], ["/\\evil.example", "/"], ["", "/"], [undefined, "/"],
  ]) assert.equal(safeReturnPath(input), expected, String(input));
});

test("step-up sign-in requests the Onesa MFA policy and returns to the page", () => {
  const url = new URL(requirementPath("mfa", "/security-upgrades"), base);
  assert.equal(url.pathname, "/auth/login");
  assert.equal(url.searchParams.get("acr_values"), MFA_ACR);
  assert.equal(url.searchParams.get("returnTo"), "/security-upgrades");
  const plain = new URL(signInPath("//evil.example"), base);
  assert.equal(plain.searchParams.get("acr_values"), null);
  assert.equal(plain.searchParams.get("returnTo"), "/");
});

test("callback outcomes resume safely and explain denials", () => {
  assert.equal(callbackResumePath({failed: false, returnTo: "/assets-endpoints", base}), "/assets-endpoints");
  assert.equal(callbackResumePath({failed: false, returnTo: "https://evil.example/", base}), "/");
  assert.equal(callbackResumePath({failed: true, oauthCode: "access_denied", returnTo: "/x", base}), "/?sign-in=denied");
  assert.equal(callbackResumePath({failed: true, oauthCode: "server_error", base}), "/?sign-in=retry");
  assert.equal(callbackResumePath({failed: true, oauthCode: "login_required", returnTo: registrationReviewPath, base}), registrationReviewPath);
});

test("API refusals map to reviewed guidance and never echo upstream text", () => {
  assert.equal(describeApiFailure(403, "Onesa MFA is required", "mfa").requirement, "mfa");
  assert.equal(describeApiFailure(401, "Invalid access token", null).requirement, "signin");
  assert.match(describeApiFailure(403, "An active Onesa Security product grant is required", null).error, /does not have Onesa Security access/);
  assert.match(describeApiFailure(403, "Organization access denied", null).error, /not a member/);
  assert.match(describeApiFailure(403, "Insufficient organization role", null).error, /role does not allow/);
  const hostile = describeApiFailure(500, "<script>secret internal detail</script>", null);
  assert.doesNotMatch(hostile.error, /secret|script/);
  assert.equal(hostile.requirement, undefined);
});

test("timestamps without an offset are treated as UTC", () => {
  assert.equal(formatUtc("2026-12-09T13:15:00"), formatUtc("2026-12-09T13:15:00+00:00"));
  assert.equal(formatUtc("2026-12-09T15:15:00+02:00"), formatUtc("2026-12-09T13:15:00Z"));
  assert.match(formatUtc("2026-12-09T13:15:00Z"), /13:15 UTC$/);
  assert.equal(formatUtc("not a date"), "Unknown time");
  assert.equal(plural(1, "proposal"), "1 proposal");
  assert.equal(plural(2, "evidence event"), "2 evidence events");
});

test("evidence pattern compiles the way browsers compile pattern attributes", () => {
  const compiled = new RegExp(`^(?:${EVIDENCE_PATTERN})$`, "v");
  assert.ok(compiled.test("review:sshd-config_0007"));
  assert.ok(!compiled.test("bad value with spaces!"));
});

test("an expired or missing sign-in transaction still lands on the explanation page", () => {
  assert.equal(callbackBase(undefined, "https://security.onesa.eu")?.href, "https://security.onesa.eu/");
  assert.equal(callbackBase("", "https://security.onesa.eu/,https://preview.example")?.href, "https://security.onesa.eu/");
  assert.equal(callbackBase("https://security.onesa.eu/x", "https://other.example")?.href, "https://security.onesa.eu/");
  assert.equal(callbackBase(undefined, "javascript:alert(1)"), null);
  assert.equal(callbackBase(undefined, undefined), null);
  const base = callbackBase(undefined, "https://security.onesa.eu");
  assert.equal(callbackResumePath({failed: true, base}), "/?sign-in=retry");
});

test("an ended token renews once, silently, and only back to this site", () => {
  assert.equal(renewalPath("/vulnerabilities"), "/session/renew?returnTo=%2Fvulnerabilities");
  assert.equal(renewalPath("https://evil.example/x"), "/session/renew?returnTo=%2F");
  const silent = new URL(silentSignInPath("/security-upgrades"), base);
  assert.equal(silent.pathname, "/auth/login");
  assert.equal(silent.searchParams.get("prompt"), "none");
  assert.equal(silent.searchParams.get("returnTo"), "/session/resume?to=%2Fsecurity-upgrades");
  assert.equal(new URL(silentSignInPath("//evil.example"), base).searchParams.get("returnTo"), "/session/resume?to=%2F");
});

test("a silent renewal that needs the user returns to the page, refusals still explain", () => {
  for (const code of ["login_required", "interaction_required", "consent_required"]) {
    assert.equal(callbackResumePath({failed: true, oauthCode: code, returnTo: "/vulnerabilities", base}), "/vulnerabilities");
  }
  assert.equal(callbackResumePath({failed: true, oauthCode: "login_required", returnTo: "https://evil.example/", base}), "/");
  assert.equal(callbackResumePath({failed: true, oauthCode: "login_required", returnTo: "https://security.onesa.eu", base}), "/");
  assert.equal(callbackResumePath({failed: true, oauthCode: "access_denied", returnTo: "/vulnerabilities", base}), "/?sign-in=denied");
  assert.equal(callbackResumePath({failed: true, oauthCode: "login_required", returnTo: registrationReviewPath, base}), registrationReviewPath);
  assert.equal(callbackResumePath({failed: false, returnTo: "https://security.onesa.eu", base}), "/");
});

test("a denied silent renewal asks the user to sign in again; a denied sign-in explains", () => {
  const renewal = renewalResumePath("/vulnerabilities");
  assert.equal(renewal, "/session/resume?to=%2Fvulnerabilities");
  // Identity's Action can only answer access_denied during prompt=none (for example
  // after the 8-hour verification window), so a silent renewal never reports a denial.
  for (const code of ["access_denied", "login_required", "server_error", undefined]) {
    assert.equal(callbackResumePath({failed: true, oauthCode: code, returnTo: renewal, base}), renewal);
  }
  assert.equal(callbackResumePath({failed: false, returnTo: renewal, base}), renewal);
  assert.equal(callbackResumePath({failed: true, oauthCode: "access_denied", returnTo: "/vulnerabilities", base}), "/?sign-in=denied");
  assert.equal(callbackResumePath({failed: true, oauthCode: "access_denied", returnTo: "/session/resumed-elsewhere", base}), "/?sign-in=denied");
});

test("a signed-out session is recognised by fingerprint, never by its raw IDs", async () => {
  const session = {user: {sub: "auth0|abc"}, internal: {sid: "sid-123", createdAt: 1765500000}};
  const marker = await endedSessionMarker(session);
  assert.match(marker, /^[0-9a-f]{64}$/);
  assert.ok(!marker.includes("sid-123") && !marker.includes("abc"));
  assert.equal(await endedSessionMarker({...session, tokenSet: {accessToken: "refreshed"}}), marker, "a token refresh keeps the same session");
  assert.notEqual(await endedSessionMarker({...session, internal: {sid: "sid-456", createdAt: 1765500000}}), marker, "a new sign-in is a new session");
  assert.match(await endedSessionMarker({user: {sub: "auth0|abc"}, internal: {sid: "", createdAt: 1765500000}}), /^[0-9a-f]{64}$/);
  assert.equal(await endedSessionMarker(null), null);
  assert.equal(await endedSessionMarker({user: {}, internal: {sid: ""}}), null);
});

test("only the identity SDK's session cookies are dropped", () => {
  for (const name of ["__session", "__session__0", "__session__12"]) assert.ok(isSessionCookie(name), name);
  for (const name of ["__session_x", "__txn_abc", "onesa_security_signed_out", "session"]) assert.ok(!isSessionCookie(name), name);
  assert.equal(withoutSessionCookies("__session__0=a; theme=dark; __session__1=b;onesa_security_signed_out=1"), "theme=dark; onesa_security_signed_out=1");
  assert.equal(withoutSessionCookies(null), "");
});
