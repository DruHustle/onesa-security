import { identityConfigured } from "../lib/auth0";
import { featureSignInPath } from "../lib/nav";

const features = [
  {
    slug: "ai-security",
    name: "AI security",
    description: "Inspect authorized AI content against your organization’s guardrail policy.",
    example: "Review whether an example prompt contains information that should be redacted.",
    action: "Sign in to inspect AI content",
  },
  {
    slug: "assets-endpoints",
    name: "Asset inventory",
    description: "See which systems enrolled collectors have reported to your organization.",
    example: "Check when a sample workstation last reported inventory.",
    action: "Sign in to view assets",
  },
  {
    slug: "security-operations",
    name: "Alert investigation",
    description: "Follow an alert back to its source events and record what the investigation found.",
    example: "Review a sample alert for repeated sign-in failures.",
    action: "Sign in to investigate alerts",
  },
  {
    slug: "security-upgrades",
    name: "Remediation review",
    description: "Document a proposed change, its impact and its rollback plan for a second reviewer.",
    example: "Prepare a sample update proposal for approval.",
    action: "Sign in to review remediation",
  },
] as const;

export type SignInNotice = "retry" | "denied" | "unavailable";

export const signInNoticeText: Record<SignInNotice, string> = {
  retry: "Onesa Security sign-in could not finish. If your access is approved, try signing in again.",
  denied: "Onesa did not allow this sign-in. Your account may not have Onesa Security access yet, or a required verification step was not completed. Ask your organization’s administrator if you need access.",
  unavailable: "Sign-in to Onesa Security is not open yet. Nothing was signed in or saved.",
};

const signUpHref = "https://account.onesa.eu/register?" + new URLSearchParams({product: "security", platform: "web", audience: "user"});

export function SecurityWelcome({registrationReturned, signInNotice}: {registrationReturned?: boolean; signInNotice?: SignInNotice} = {}) {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner welcome-tour">
        <div className="brand-icon big" aria-hidden="true">O</div>
        <h1>Onesa Security</h1>
        <p>Investigate security events, track reported assets and review proposed remediation. Sign in with an approved Onesa Security account to access your organization’s workspace.</p>
        {registrationReturned && <p className="notice" role="status">Your organization must approve Security access. If you requested access, wait for your administrator to review it.</p>}
        {signInNotice && (identityConfigured || signInNotice === "unavailable") && <p className="notice" role="status">{signInNoticeText[signInNotice]}</p>}
        {identityConfigured ? (
          <div className="welcome-actions">
            <a className="primary-link" href="/auth/login">Sign in</a>
            <a href={signUpHref}>Sign up</a>
          </div>
        ) : (
          signInNotice !== "unavailable" && <div className="notice" role="status">Sign-in to Onesa Security is not open yet.</div>
        )}
        <section aria-labelledby="welcome-features">
          <h2 id="welcome-features">Features</h2>
          <div className="panel-grid">
            {features.map(({ slug, name, description, example, action }) => (
              <article className="panel welcome-feature" key={slug}>
                <h3>{name}</h3>
                <p>{description}</p>
                <p className="muted"><strong>Example</strong> {example}</p>
                {identityConfigured && <a href={featureSignInPath(slug)}>{action}</a>}
              </article>
            ))}
          </div>
        </section>
        <p className="welcome-footnote">Onesa Security shows only data reported by your organization’s authorized sources. Modules that are not ready are labeled as planned. <a href="https://docs.onesa.eu">Documentation</a></p>
      </div>
    </main>
  );
}
