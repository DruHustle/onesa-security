import { identityConfigured } from "../lib/auth0";
import { featureSignInPath } from "../lib/nav";
import {HeroArt, Icon} from "./Icons";
import {Opening} from "./Opening";
import {SiteLinks} from "./SiteLinks";

const features = [
  {slug: "security-operations", name: "Follow every alert to its source", line: "See the events behind each alert, then record what you found.", action: "Sign in to investigate alerts"},
  {slug: "vulnerabilities", name: "Sort real risks from the noise", line: "Most severe first, each with its evidence.", action: "Sign in to review weaknesses"},
  {slug: "security-upgrades", name: "Every fix, double-checked", line: "A second person approves each plan.", action: "Sign in to plan fixes"},
  {slug: "ai-security", name: "Put AI prompts to the test", line: "Check for prompt injection and secrets before a model sees them.", action: "Sign in to check AI prompts"},
] as const;

// What the product does and does not do. Each line states current behaviour, never a promise.
const principles = [
  {name: "Your sources only", line: "Alerts and weaknesses come from the sources your organization connects."},
  {name: "People decide", line: "Fixes are planned and approved here. Nothing changes on your systems automatically."},
  {name: "An empty page is not an all-clear", line: "It only means that nothing has been reported yet."},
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
      <Opening>
        <h1>From alert to answer.</h1>
        <p>Clear next steps from what your own systems report.</p>
        {signedOut && !signInNotice && <div className="opening-notice" role="status">You have signed out of Onesa Security.</div>}
        {registrationReturned && <div className="opening-notice" role="status">Your organization must approve Security access. If you requested access, wait for your administrator to review it.</div>}
        {signInNotice && (identityConfigured || signInNotice === "unavailable") && <div className="opening-notice" role="status">{signInNoticeText[signInNotice]}</div>}
        {identityConfigured ? (
          <div className="opening-actions">
            <a className="opening-primary" href="/auth/login">Sign in</a>
            <a className="opening-secondary" href={signUpHref}>Create an account</a>
          </div>
        ) : (
          signInNotice !== "unavailable" && <div className="opening-notice" role="status">Sign-in to Onesa Security is not open yet.</div>
        )}
        {identityConfigured && <small>Sign in with an approved Onesa account.</small>}
      </Opening>
      <div className="welcome-body">
        <section aria-labelledby="welcome-features">
          <h2 id="welcome-features">Four ways to stay in control</h2>
          <ul className="welcome-features">
            {features.map(({slug, name, line, action}) => (
              <li key={slug}>
                <span className="feature-icon"><Icon name={slug}/></span>
                <h3>{name}</h3>
                <p>{line}</p>
                {identityConfigured && <a href={featureSignInPath(slug)}>{action}</a>}
              </li>
            ))}
          </ul>
        </section>
        <section className="welcome-principles" aria-labelledby="welcome-principles">
          <HeroArt/>
          <div>
            <h2 id="welcome-principles"><span>Your systems speak.</span> <span>You decide.</span></h2>
            <dl>{principles.map(({name, line}) => <div key={name}><dt>{name}</dt><dd>{line}</dd></div>)}</dl>
          </div>
        </section>
        <p className="welcome-footnote">Onesa Security never shows sample or simulated data: an empty page means nothing has been reported yet. Features that are not ready are marked Planned. <a href="https://docs.onesa.eu">Documentation</a></p>
        <SiteLinks/>
      </div>
    </main>
  );
}
