import "server-only";
import { auth0 } from "./auth0";
import {readSecurityApiConfig} from "./api-config";
import {describeApiFailure, notConfigured, serviceUnavailable, sessionEnded, type ApiFailure} from "./api-errors";

export type ApiResult<T> = { ok: true; data: T } | ApiFailure;

export async function securityApi<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  // Never fetch a URL or tenant ID supplied by a browser. Only known relative API paths.
  if (!/^\/v1\/[a-z0-9/-]+$/.test(path)) return {ok: false, status: 400, error: "Invalid API path"};
  const config = readSecurityApiConfig();
  if (!config) return notConfigured;
  let token: string;
  try {
    ({token} = await auth0.getAccessToken());
  } catch {
    // Missing session or a refresh the identity provider refused: the user must sign in again.
    return sessionEnded;
  }
  try {
    const response = await fetch(config.origin + path, {
      ...init, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10000),
      headers: {
        "Authorization": `Bearer ${token}`,
        "X-Onesa-Organization": config.organization,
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
