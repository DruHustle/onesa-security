import type {AccessRequirement} from "./sign-in";

// renewable: the access token ended while the sign-in may still be valid.
// title: a short heading for full-page refusals. requestAccess: the account can ask
// for Onesa Security access in Onesa Account (product access is granted there).
export type ApiFailure = {ok: false; status: number; error: string; requirement?: AccessRequirement; renewable?: true; title?: string; requestAccess?: true};

// Existing Onesa accounts request another product under Account → Product access.
export const requestAccessHref = "https://account.onesa.eu/account#product-access";

// Map Security API refusals to plain guidance. Only fixed, reviewed sentences are
// shown: upstream text is matched against known API details and never echoed.
export function describeApiFailure(status: number, detail: unknown, authRequirement: string | null): ApiFailure {
  const known = typeof detail === "string" ? detail : "";
  if (status === 403 && authRequirement === "mfa") {
    return {ok: false, status, requirement: "mfa", title: "Verify it’s you",
      error: "Verify your identity with multi-factor authentication to continue. Staff roles and approvals need a recent second factor."};
  }
  if (status === 401) {
    return {ok: false, status, requirement: "signin", title: "Your session has ended", error: "Your Onesa session has ended. Sign in again to continue."};
  }
  if (status === 403) {
    if (known === "An active Onesa Security product grant is required") {
      return {ok: false, status, title: "Onesa Security access needed", requestAccess: true,
        error: "Your Onesa account does not have Onesa Security access yet. Request it in your Onesa account; your organization’s administrator then reviews the request."};
    }
    if (known === "Organization access denied") {
      return {ok: false, status, title: "Not a member of this workspace",
        error: "Your Onesa account is not a member of this organization’s Security workspace. Ask an organization owner to add you."};
    }
    if (known === "A separate owner must review this proposal") {
      return {ok: false, status, error: "A different organization owner must review your own proposal."};
    }
    return {ok: false, status, title: "Your role can’t do this", error: "Your organization role does not allow this action."};
  }
  if (status === 404) return {ok: false, status, error: "This record no longer exists. Refresh the page."};
  if (status === 409) return {ok: false, status, error: "Someone else changed this record. Refresh the page and try again."};
  if (status === 413) return {ok: false, status, error: "The request is too large."};
  if (status === 400 || status === 422) return {ok: false, status, error: "Some details are missing or not in the expected format. Check the form and try again."};
  return {ok: false, status, title: "Onesa Security is unavailable", error: "Onesa Security is temporarily unavailable. Try again in a moment."};
}

export const sessionEnded: ApiFailure = {ok: false, status: 401, requirement: "signin", renewable: true, title: "Your session has ended",
  error: "Your Onesa session has ended. Sign in again to continue."};
export const serviceUnavailable: ApiFailure = {ok: false, status: 503, title: "Onesa Security is unavailable",
  error: "Onesa Security is temporarily unavailable. Try again in a moment."};
export const notConfigured: ApiFailure = {ok: false, status: 503, title: "Workspace not connected yet",
  error: "This Onesa Security workspace is not connected yet. Try again later."};
