import {redirect} from "next/navigation";
import {auth0, identityConfigured, registrationReviewPath} from "../lib/auth0";
import {securityApi} from "../lib/server-api";
import {Shell, SectionHeader, WorkspaceAccess, EmptyState, roleLabel} from "../components/Shell";
import {SecurityWelcome, signInNoticeText, type SignInNotice} from "../components/SecurityWelcome";
import {renewEndedSession} from "../lib/session-renewal";
import {isWorkspaceRole} from "../lib/nav";

interface Summary {organization_id: string; organization_name?: string | null; role: string; assets: number; events: number; alerts: number; collectors: number; findings: number; remediation_proposals: number; real_data: boolean; source: string}

const notices = new Set<SignInNotice>(["retry", "denied", "unavailable"]);

export default async function Overview({searchParams}: {searchParams: Promise<Record<string, string | string[] | undefined>>}) {
  const {registration, "sign-in": signIn} = await searchParams;
  const session = await auth0.getSession();
  const notice = typeof signIn === "string" && notices.has(signIn as SignInNotice) ? signIn as SignInNotice : undefined;
  if (!session) {
    if (registration === "complete" && identityConfigured)
      redirect("/auth/login?" + new URLSearchParams({prompt: "none", returnTo: registrationReviewPath}));
    return <SecurityWelcome registrationReturned={registration === "complete" || registration === "review"} signInNotice={notice}/>;
  }
  const response = await securityApi<Summary>("/v1/overview");
  if (!response.ok) {
    // A sign-in that just failed keeps the earlier (ended) session: explain the failure.
    if (notice && response.renewable) return <WorkspaceAccess message={signInNoticeText[notice]} requirement="signin"/>;
    await renewEndedSession(response, "/");
    return <WorkspaceAccess message={response.error} requirement={response.requirement} retry={response.status >= 500}/>;
  }
  if (!isWorkspaceRole(response.data.role)) return <WorkspaceAccess message="Your organization role could not be verified. Ask an organization owner to check your membership."/>;
  const cards = [
    {name: "Managed assets", value: response.data.assets, text: "Reporting through enrolled collectors"},
    {name: "Security events", value: response.data.events, text: "Persisted normalized events"},
    {name: "Detection alerts", value: response.data.alerts, text: "Explainable rule-based findings"},
    {name: "Collectors", value: response.data.collectors, text: "Registered collection identities"},
    {name: "Reported findings", value: response.data.findings, text: "Not confirmed exploitation"},
    {name: "Remediation proposals", value: response.data.remediation_proposals, text: "Planning and approvals; execution disabled"},
  ];
  return <Shell active="" name={session.user.name} role={response.data.role} organization={response.data.organization_name}><SectionHeader kicker="SECURITY OVERVIEW / FOUNDATION" title="Security command center" description="Organization-scoped defensive operations backed by authorized sources. No synthetic findings or fabricated threat scores."/>
    <div className="header-trailing"><span className="data-chip"><span className="status-dot"/> Live database view</span><span>Role: {roleLabel(response.data.role)}</span></div>
      <div className="stats">{cards.map(card=><article className="metric" key={card.name}><p>{card.name}</p><strong>{card.value.toLocaleString("en")}</strong><span>{card.text}</span></article>)}</div>
      <div className="panel-grid"><section className="panel"><div className="panel-heading"><div><h2>Collection coverage</h2><p>Visibility only into systems that report to this tenant.</p></div></div>{response.data.assets === 0 ? <EmptyState heading="No endpoints are reporting" body="Enroll an authorized collector using the API before counting an asset as monitored."/> : <p className="info-text">{response.data.assets.toLocaleString("en")} inventory {response.data.assets === 1 ? "record is" : "records are"} stored. This does not establish continuous endpoint protection.</p>}</section>
      <section className="panel"><div className="panel-heading"><div><h2>Response posture</h2><p>Incidents must be triaged based on evidence.</p></div></div><div className="info-list"><div><strong>AI guardrails</strong><span>Deterministic baseline inspection</span></div><div><strong>Threat detection</strong><span>Version 1 rules for sign-in failures and privileged changes</span></div><div><strong>Remediation</strong><span>Approval workflow and execution not enabled</span></div></div></section></div>
  </Shell>;
}
