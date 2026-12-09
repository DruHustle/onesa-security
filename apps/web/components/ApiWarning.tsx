import type {ApiFailure} from "../lib/api-errors";
import {requirementPath} from "../lib/sign-in";

// Inline notice for a failed server-side API read, with the next step when one exists.
export function ApiWarning({failure, returnTo}: {failure: ApiFailure; returnTo: string}) {
  return <div className="notice" role="status">
    <p>{failure.error}</p>
    {failure.requirement === "mfa" && <a className="inline-action" href={requirementPath("mfa", returnTo)}>Verify with multi-factor authentication</a>}
    {failure.requirement === "signin" && <a className="inline-action" href={requirementPath("signin", returnTo)}>Sign in again</a>}
    {!failure.requirement && failure.status >= 500 && <a className="inline-action" href={returnTo}>Try again</a>}
  </div>;
}
