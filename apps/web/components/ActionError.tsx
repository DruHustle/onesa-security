"use client";
import {requirementPath, type AccessRequirement} from "../lib/sign-in";

export type ActionFailure = {message: string; requirement?: AccessRequirement};

// Reads the BFF's reviewed error sentence and any sign-in requirement.
export async function readActionFailure(response: Response, fallback: string): Promise<ActionFailure> {
  try {
    const body = await response.json() as {error?: unknown; requirement?: unknown};
    const requirement = body.requirement === "mfa" || body.requirement === "signin" ? body.requirement : undefined;
    return {message: typeof body.error === "string" && body.error ? body.error : fallback, requirement};
  } catch {
    return {message: fallback};
  }
}

export const unavailable: ActionFailure = {message: "Onesa Security is temporarily unavailable. Try again in a moment."};

export function ActionError({failure}: {failure: ActionFailure | null}) {
  if (!failure) return null;
  const here = typeof window === "undefined" ? "/" : window.location.pathname + window.location.search;
  return <div role="alert" className="form-error">
    <p>{failure.message}</p>
    {failure.requirement && <a className="inline-action" href={requirementPath(failure.requirement, here)}>
      {failure.requirement === "mfa" ? "Verify with multi-factor authentication" : "Sign in again"}
    </a>}
  </div>;
}
