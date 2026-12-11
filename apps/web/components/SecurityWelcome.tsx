import { identityConfigured } from "../lib/auth0";
import { featureSignInPath } from "../lib/nav";
import {BrandLockup} from "./BrandLockup";

const features = [
  {
    slug: "security-operations",
    name: "Follow every alert to its source",
    description: "See alerts raised from your systems’ security events, follow each one back to the events behind it, and record what you found.",
    example: "Several failed sign-ins for one user within five minutes.",
    action: "Sign in to investigate alerts",
  },
  {
    slug: "vulnerabilities",
    name: "Sort real risks from the noise",
    description: "Work through weaknesses your collectors report, most severe first, and record each outcome with its evidence.",
    example: "Remote desktop open without network-level authentication.",
    action: "Sign in to review weaknesses",
  },
  {
    slug: "security-upgrades",
    name: "Fix with a second pair of eyes",
    description: "Write down a proposed change, its impact and how to roll it back. A different owner approves or rejects it; nothing runs automatically.",
    example: "A configuration change scheduled for a maintenance window.",
    action: "Sign in to plan fixes",
  },
  {
    slug: "ai-security",
    name: "Put AI prompts to the test",
    description: "Test text against your organization’s AI guardrail policy before it reaches a model.",
    example: "A prompt that tries to override instructions or contains an email address.",
    action: "Sign in to check AI prompts",
  },
] as const;

export type SignInNotice = "retry" | "denied" | "unavailable";

export const signInNoticeText: Record<SignInNotice, string> = {
  retry: "Onesa Security sign-in could not finish. If your access is approved, try signing in again.",
  denied: "Onesa did not allow this sign-in. Your account may not have Onesa Security access yet, or a required verification step was not completed. Ask your organization’s administrator if you need access.",
  unavailable: "Sign-in to Onesa Security is not open yet. Nothing was signed in or saved.",
};

const signUpHref = "https://account.onesa.eu/register?" + new URLSearchParams({product: "security", platform: "web", audience: "user"});

export function SecurityWelcome({registrationReturned, signInNotice, signedOut}: {registrationReturned?: boolean; signInNotice?: SignInNotice; signedOut?: boolean} = {}) {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner welcome-tour">
        <BrandLockup/>
        <h1>See what matters. Act with confidence.</h1>
        <p>Onesa Security turns what your own systems report into clear next steps: alerts to investigate, weaknesses to settle and fixes your team signs off together. Sign in with an approved Onesa account to open your organization’s workspace.</p>
        {signedOut && !signInNotice && <p className="notice info" role="status">You have signed out of Onesa Security.</p>}
        {registrationReturned && <p className="notice" role="status">Your organization must approve Security access. If you requested access, wait for your administrator to review it.</p>}
        {signInNotice && (identityConfigured || signInNotice === "unavailable") && <p className="notice" role="status">{signInNoticeText[signInNotice]}</p>}
        {identityConfigured ? (
          <div className="welcome-actions">
            <a className="primary-link" href="/auth/login">Sign in</a>
            <a className="secondary-link" href={signUpHref}>Create an account</a>
          </div>
        ) : (
          signInNotice !== "unavailable" && <div className="notice" role="status">Sign-in to Onesa Security is not open yet.</div>
        )}
        <section aria-labelledby="welcome-features">
          <h2 id="welcome-features">Four ways to stay in control</h2>
          <div className="panel-grid">
            {features.map(({ slug, name, description, example, action }) => (
              <article className="panel welcome-feature" key={slug}>
                <h3>{name}</h3>
                <p>{description}</p>
                <p className="muted"><strong>For example:</strong> {example}</p>
                {identityConfigured && <a href={featureSignInPath(slug)}>{action}</a>}
              </article>
            ))}
          </div>
        </section>
        <p className="welcome-footnote">Onesa Security never shows sample or simulated data: an empty page means nothing has been reported yet. Features that are not ready are marked Planned. <a href="https://docs.onesa.eu">Documentation</a></p>
      </div>
    </main>
  );
}
