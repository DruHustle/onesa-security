import "server-only";
import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import type {ApiFailure} from "./api-errors";
import {RENEWAL_GUARD_COOKIE, renewalPath} from "./sign-in";

// Renew an ended access token once, without any prompt, and come back to the page.
// Not for API refusals (a fresh token would be refused the same way) and never twice
// within the guard window, so a failed renewal falls through to "Sign in again".
export async function renewEndedSession(failure: ApiFailure, returnTo: string) {
  if (!failure.renewable) return;
  if ((await cookies()).has(RENEWAL_GUARD_COOKIE)) return;
  redirect(renewalPath(returnTo));
}
