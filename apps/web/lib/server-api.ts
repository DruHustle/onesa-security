import "server-only";
import { auth0 } from "./auth0";
import {readSecurityApiConfig} from "./api-config";
import {describeApiFailure, notConfigured, serviceUnavailable, sessionEnded, type ApiFailure} from "./api-errors";

export type ApiResult<T> = { ok: true; data: T } | ApiFailure;

/** A name to show colleagues: the profile name, never an email address. */
export function ownDisplayName(user: {name?: unknown; nickname?: unknown} | undefined): string | undefined {
  for (const value of [user?.name, user?.nickname]) {
    if (typeof value !== "string") continue;
    const name = value.replace(/\s+/g, " ").trim();
    if (name && name.length <= 120 && !name.includes("@")) return name;
  }
  return undefined;
}

export function securityApi<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  return requestSecurity<T>(path, init);
}

export function securityWorkQueue<T>(path: "/v1/alerts" | "/v1/findings" | "/v1/remediation-proposals"): Promise<ApiResult<T>> {
  return requestSecurity<T>(path, undefined, "?include_open=true");
}

/** The latest systems, plus quiet ones that newer reports would push off the list. */
export function securitySystems<T>(): Promise<ApiResult<T>> {
  return requestSecurity<T>("/v1/assets", undefined, "?include_quiet=true");
}

async function requestSecurity<T>(path: string, init: RequestInit | undefined, query: "" | "?include_open=true" | "?include_quiet=true" = ""): Promise<ApiResult<T>> {
  // Never fetch a URL or tenant ID supplied by a browser. Only known relative API paths.
  if (!/^\/v1\/[a-z0-9/-]+$/.test(path)) return {ok: false, status: 400, error: "Invalid API path"};
  const config = readSecurityApiConfig();
  if (!config) return notConfigured;
  let token: string;
  let displayName: string | undefined;
  try {
    ({token} = await auth0.getAccessToken());
    displayName = ownDisplayName((await auth0.getSession())?.user);
  } catch {
    // Missing session or a refresh the identity provider refused: the user must sign in again.
    return sessionEnded;
  }
  try {
    const response = await fetch(config.origin + path + query, {
      ...init, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10000),
      headers: {
        "Authorization": `Bearer ${token}`,
        "X-Onesa-Organization": config.organization,
        // The member's own name from their verified sign-in, so colleagues see a name, not an ID.
        ...(displayName ? {"X-Onesa-Display-Name": encodeURIComponent(displayName)} : {}),
        "Accept": "application/json",
        ...(init?.body ? {"Content-Type": "application/json"} : {}),
      },
    });
    if (!response.ok) {
      let detail: unknown;
      try { detail = (await response.json() as {detail?: unknown})?.detail; } catch { detail = undefined; }
      return describeApiFailure(response.status, detail, response.headers.get("X-Onesa-Auth-Requirement"));
    }
    return {ok: true, data: await response.json() as T};
  } catch {
    return serviceUnavailable;
  }
}
