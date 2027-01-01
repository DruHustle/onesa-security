import Link from "next/link";
import {cookies} from "next/headers";
import {redirect} from "next/navigation";
import {auth0, identityConfigured, registrationReviewPath} from "../lib/auth0";
import {securityApi, securityWorkQueue} from "../lib/server-api";
import {Shell, SectionHeader, WorkspaceAccess, type Attention} from "../components/Shell";
import {SecurityWelcome, signInNoticeText, type SignInNotice} from "../components/SecurityWelcome";
import {renewEndedSession} from "../lib/session-renewal";
import {hasAnalystAccess, isWorkspaceRole} from "../lib/nav";
import {formatUtc, plural} from "../lib/format";
import {SIGNED_OUT_COOKIE} from "../lib/sign-in";
import {attentionItems, nothingOpen, type AttentionAlert, type AttentionFinding, type AttentionProposal, type ReportingStatus} from "../lib/attention";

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
  const [alerts, findings, proposals, reporting] = await Promise.all([
    securityWorkQueue<AttentionAlert[]>("/v1/alerts"),
    securityWorkQueue<AttentionFinding[]>("/v1/findings"),
    securityWorkQueue<AttentionProposal[]>("/v1/remediation-proposals"),
    securityApi<ReportingStatus>("/v1/reporting-status"),
  ]);
  const queues = alerts.ok && findings.ok && proposals.ok ? {alerts: alerts.data, findings: findings.data, proposals: proposals.data} : null;
  const items = attentionItems({...(queues ?? {alerts: [], findings: [], proposals: []}),
    reporting: reporting.ok ? reporting.data : null, role: data.role, me: session.user.sub || ""});
  // What could not be checked is said, next to whatever could: it must never read as "all fine".
  const unchecked = [
    !queues && "Open work could not be loaded just now. Refresh the page to try again.",
    !reporting.ok && "Onesa Security could not check just now whether your systems still report. Refresh the page to try again.",
  ].filter(text => text !== false);
  const firstRun = data.collectors === 0 && data.assets === 0 && data.events === 0 && data.findings === 0;
  const organization = data.organization_name || "your organization";
  const cards = [
    // A system that was added again counts once; without the status check only all its entries are known.
    {name: "Reported systems", value: reporting.ok ? reporting.data.systems : data.assets, href: "/assets-endpoints",
      text: reporting.ok ? "All systems your collectors have reported so far" : "A system that was added again counts again"},
    {name: "Security events", value: data.events, text: "Events received from collectors", href: "/threat-detection"},
    {name: "Alerts", value: data.alerts, text: "Raised by detection rules, open and closed", href: "/security-operations?view=all"},
    {name: "Weaknesses", value: data.findings, text: "Reported by collectors. Not proof of exploitation", href: "/vulnerabilities?view=all"},
    {name: "Fix plans", value: data.remediation_proposals, text: "Plans only. Nothing runs automatically", href: "/security-upgrades"},
    {name: "Collectors", value: data.collectors, text: "Enrolled so far, expired and revoked included"},
  ];
  return <Shell active="" name={session.user.name} role={data.role} organization={data.organization_name} attention={data.attention}>
    <SectionHeader kicker="Overview" icon="overview" title="Security overview" description={`Where ${organization} needs you today, from what your connected sources report.`}/>
    <div className="header-trailing"><span className="data-chip">As of {formatUtc(new Date().toISOString())}</span><a href="/">Refresh</a></div>
    {firstRun ? <GetStarted canReview={hasAnalystAccess(data.role)}/> : <section className="panel" aria-labelledby="attention-heading">
      <div className="panel-heading"><div><h2 id="attention-heading">Where you’re needed</h2><p>Each queue counts up to 100 open items.</p></div></div>
      {items.length > 0 && <ul className="attention-list">{items.map(item => <li key={item.key} className={`attention-item ${item.tone}`}>
          <div><strong>{item.title}</strong><span>{item.detail}</span></div>
          <Link className="attention-link" href={item.href}>{item.action}<span className="visually-hidden">: {item.title}</span></Link>
        </li>)}</ul>}
      {unchecked.map(text => <p className="info-text" key={text}>{text}</p>)}
      {reporting.ok && !items.length && !unchecked.length && <p className="info-text">{nothingOpen(reporting.data)}</p>}
    </section>}
    <h2 className="visually-hidden">Totals</h2>
    <div className="stats">{cards.map(card => {
      const body = <><p>{card.name}</p><strong>{card.value.toLocaleString("en")}</strong><span>{card.text}</span></>;
      return card.href ? <Link className="metric metric-link" href={card.href} key={card.name}>{body}</Link> : <article className="metric" key={card.name}>{body}</article>;
    })}</div>
    <section className="panel"><div className="panel-heading"><div><h2>What Onesa Security watches today</h2><p>So you know what an empty page does and does not mean.</p></div></div>
      <div className="info-list">
        <div><strong>Alerts</strong><span>Repeated failed sign-ins, privilege changes and persistence on endpoints, from {plural(data.collectors, "enrolled collector")}</span></div>
        <div><strong>Weaknesses</strong><span>Reported by collectors. Onesa Security does not scan systems itself</span></div>
        <div><strong>AI guardrails</strong><span>Pattern checks for prompt injection and secrets. Email addresses can be masked</span></div>
        <div><strong>Fixes</strong><span>Planned and approved here. Nothing is changed on your systems automatically</span></div>
      </div>
    </section>
  </Shell>;
}

function GetStarted({canReview}: {canReview: boolean}) {
  return <section className="panel" aria-labelledby="get-started-heading">
    <div className="panel-heading"><div><h2 id="get-started-heading">Bring your workspace to life</h2><p>No data has been reported to this workspace yet. Nothing here is sample data.</p></div></div>
    <ol className="steps">
      <li><strong>Connect a collector to each system you want to watch.</strong><span>Administrators and owners add collectors under <Link href="/integrations">Integrations</Link>. Ask your Onesa contact for the collector guide.</span></li>
      <li><strong>Check that your systems appear.</strong><span>Each enrolled system shows on <Link href="/assets-endpoints">Assets &amp; Endpoints</Link> once it reports.</span></li>
      <li><strong>Alerts and weaknesses then arrive on their own.</strong><span>{canReview ? "You can triage them on Security Operations and Vulnerabilities." : "Analysts triage them; you can follow along on every page."}</span></li>
      <li><strong>Try the AI guardrail check now.</strong><span>It needs no collector: <Link href="/ai-security">check a prompt against your policy</Link>.</span></li>
    </ol>
  </section>;
}
