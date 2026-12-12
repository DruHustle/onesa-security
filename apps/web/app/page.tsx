import Link from "next/link";
import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import {auth0, identityConfigured, registrationReviewPath} from "../lib/auth0";
import {securityApi} from "../lib/server-api";
import {Shell, SectionHeader, WorkspaceAccess, roleLabel, type Attention} from "../components/Shell";
import {SecurityWelcome, signInNoticeText, type SignInNotice} from "../components/SecurityWelcome";
import {renewEndedSession} from "../lib/session-renewal";
import {hasAnalystAccess, isWorkspaceRole} from "../lib/nav";
import {formatUtc, plural} from "../lib/format";
import {SIGNED_OUT_COOKIE} from "../lib/sign-in";
import {attentionItems, type AttentionAlert, type AttentionFinding, type AttentionProposal} from "../lib/attention";

interface Summary {organization_id: string; organization_name?: string | null; role: string; assets: number; events: number; alerts: number; collectors: number; findings: number; remediation_proposals: number; real_data: boolean; source: string; attention?: Attention}

const notices = new Set<SignInNotice>(["retry", "denied", "unavailable"]);

export default async function Overview({searchParams}: {searchParams: Promise<Record<string, string | string[] | undefined>>}) {
  const {registration, "sign-in": signIn} = await searchParams;
  const session = await auth0.getSession();
  const notice = typeof signIn === "string" && notices.has(signIn as SignInNotice) ? signIn as SignInNotice : undefined;
  if (!session) {
    if (registration === "complete" && identityConfigured)
      redirect("/auth/login?" + new URLSearchParams({prompt: "none", returnTo: registrationReviewPath}));
    const signedOut = (await cookies()).has(SIGNED_OUT_COOKIE);
    return <SecurityWelcome registrationReturned={registration === "complete" || registration === "review"} signInNotice={notice} signedOut={signedOut}/>;
  }
  const response = await securityApi<Summary>("/v1/overview");
  if (!response.ok) {
    // A sign-in that just failed keeps the earlier (ended) session: explain the failure.
    if (notice && response.renewable) return <WorkspaceAccess title="Sign-in did not finish" message={signInNoticeText[notice]} requirement="signin"/>;
    await renewEndedSession(response, "/");
    return <WorkspaceAccess title={response.title} message={response.error} requirement={response.requirement} requestAccess={response.requestAccess} retry={response.status >= 500}/>;
  }
  const data = response.data;
  if (!isWorkspaceRole(data.role)) return <WorkspaceAccess title="Role not recognised" message="Your organization role could not be verified. Ask an organization owner to check your membership."/>;
  const [alerts, findings, proposals] = await Promise.all([
    securityApi<AttentionAlert[]>("/v1/alerts"),
    securityApi<AttentionFinding[]>("/v1/findings"),
    securityApi<AttentionProposal[]>("/v1/remediation-proposals"),
  ]);
  const queuesLoaded = alerts.ok && findings.ok && proposals.ok;
  const items = queuesLoaded ? attentionItems({alerts: alerts.data, findings: findings.data, proposals: proposals.data,
    role: data.role, me: session.user.sub || ""}) : [];
  const firstRun = data.collectors === 0 && data.assets === 0 && data.events === 0 && data.findings === 0;
  const organization = data.organization_name || "your organization";
  const cards = [
    {name: "Systems reporting", value: data.assets, text: "Assets your collectors have reported", href: "/assets-endpoints"},
    {name: "Security events", value: data.events, text: "Events received from collectors", href: "/threat-detection"},
    {name: "Alerts", value: data.alerts, text: "Raised by detection rules, open and closed", href: "/security-operations?view=all"},
    {name: "Weaknesses", value: data.findings, text: "Reported by collectors; not proof of exploitation", href: "/vulnerabilities?view=all"},
    {name: "Fix plans", value: data.remediation_proposals, text: "Plans only; nothing runs automatically", href: "/security-upgrades"},
    {name: "Collectors", value: data.collectors, text: "Enrolled collection identities"},
  ];
  return <Shell active="" name={session.user.name} role={data.role} organization={data.organization_name} attention={data.attention}>
    <SectionHeader kicker="Overview" icon="overview" title="Security overview" description={`Where ${organization} needs you today, from what your connected sources report.`}/>
    <div className="header-trailing"><span className="data-chip">As of {formatUtc(new Date().toISOString())}</span><a href="/">Refresh</a><span>Your role: {roleLabel(data.role)}</span></div>
    {firstRun ? <GetStarted canReview={hasAnalystAccess(data.role)}/> : <section className="panel" aria-labelledby="attention-heading">
      <div className="panel-heading"><div><h2 id="attention-heading">Where you’re needed</h2><p>Open work across alerts, weaknesses and fix plans.</p></div></div>
      {!queuesLoaded ? <p className="info-text">Open work could not be loaded just now. Refresh the page to try again.</p>
        : items.length ? <ul className="attention-list">{items.map(item => <li key={item.key} className={`attention-item ${item.tone}`}>
          <div><strong>{item.title}</strong><span>{item.detail}</span></div>
          <Link className="attention-link" href={item.href}>{item.action}<span className="visually-hidden">: {item.title}</span></Link>
        </li>)}</ul>
        : <p className="info-text">Nothing needs attention right now. This covers only what your connected sources have reported.</p>}
    </section>}
    <h2 className="visually-hidden">Totals</h2>
    <div className="stats">{cards.map(card => {
      const body = <><p>{card.name}</p><strong>{card.value.toLocaleString("en")}</strong><span>{card.text}</span></>;
      return card.href ? <Link className="metric metric-link" href={card.href} key={card.name}>{body}</Link> : <article className="metric" key={card.name}>{body}</article>;
    })}</div>
    <section className="panel"><div className="panel-heading"><div><h2>What Onesa Security watches today</h2><p>So you know what an empty page does and does not mean.</p></div></div>
      <div className="info-list">
        <div><strong>Alerts</strong><span>Repeated failed sign-ins, privilege changes and persistence on endpoints, from {plural(data.collectors, "enrolled collector")}</span></div>
        <div><strong>Weaknesses</strong><span>Reported by collectors; Onesa Security does not scan systems itself</span></div>
        <div><strong>AI guardrails</strong><span>Pattern checks for prompt injection and secrets; email addresses masked</span></div>
        <div><strong>Fixes</strong><span>Planned and approved here; nothing is changed on your systems automatically</span></div>
      </div>
    </section>
  </Shell>;
}

function GetStarted({canReview}: {canReview: boolean}) {
  return <section className="panel" aria-labelledby="get-started-heading">
    <div className="panel-heading"><div><h2 id="get-started-heading">Bring your workspace to life</h2><p>No data has been reported to this workspace yet. Nothing here is sample data.</p></div></div>
    <ol className="steps">
      <li><strong>Connect a collector to each system you want to watch.</strong><span>An administrator enrolls collectors through the Onesa Security API today; enrolling from this page is planned. Ask your Onesa contact for the collector guide.</span></li>
      <li><strong>Check that your systems appear.</strong><span>Each enrolled system shows on <Link href="/assets-endpoints">Assets &amp; Endpoints</Link> once it reports.</span></li>
      <li><strong>Alerts and weaknesses then arrive on their own.</strong><span>{canReview ? "You can triage them on Security Operations and Vulnerabilities." : "Analysts triage them; you can follow along on every page."}</span></li>
      <li><strong>Try the AI guardrail check now.</strong><span>It needs no collector: <Link href="/ai-security">check a prompt against your policy</Link>.</span></li>
    </ol>
  </section>;
}
