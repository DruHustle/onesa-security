import type {Metadata} from "next";
import Link from "next/link";
import {notFound, redirect} from "next/navigation";
import {auth0, identityConfigured} from "../../lib/auth0";
import {actorLabel, auditActionLabel, eventTypeLabel, formatUtc, formatWhen, parseUtc, plural, severityRank} from "../../lib/format";
import {safeReturnPath} from "../../lib/sign-in";
import {securityApi, securitySystems, securityWorkQueue} from "../../lib/server-api";
import {alertSystems, countSystems, systemMarks, systemNamer, type SystemRef, type SystemState} from "../../lib/systems";
import {canOpenSection, hasAdminAccess, hasAnalystAccess, featureSignInPath, sectionAudience, sections} from "../../lib/nav";
import {Shell, SectionHeader, Warning, RoleNote, WorkspaceAccess, roleLabel, type Attention} from "../../components/Shell";
import {renewEndedSession} from "../../lib/session-renewal";
import {matches, searchQuery} from "../../lib/search";
import {SearchForm} from "../../components/SearchForm";
import {EmptyState} from "../../components/EmptyState";
import {DataTable} from "../../components/DataTable";
import {ApiWarning} from "../../components/ApiWarning";
import {AgentTraceLive} from "../../components/AgentTraceLive";
import {GuardrailTester} from "../../components/GuardrailTester";
import {PolicyEditor} from "../../components/PolicyEditor";
import {AlertAction} from "../../components/AlertAction";
import {FindingAction, ProposalCreator, ProposalDecision} from "../../components/ReviewActions";
import {CollectorEnroll, CollectorRevoke} from "../../components/CollectorAdmin";

type Asset = {id: string; label: string; category: string; os_family: string|null; external_ref: string; last_seen: string; state?: SystemState};
type Event = SystemRef & {id: string; event_type: string; subject_ref: string; occurred_at: string};
type Alert = {systems?: SystemRef[]; systems_limited?: boolean; unnamed_events?: boolean; id: string; rule_id: string; title: string; explanation: string; severity: string; status: string; subject_ref: string; event_ids: string[]; assigned_to: string|null; disposition: string|null; created_at: string};
type Finding = {asset_label?: string|null; id: string; title: string; category: string; severity: string; asset_ref: string; status: string; cve_id: string|null; evidence_ref: string; source: string; last_seen: string; verified_by: string|null};
type Proposal = {id: string; finding_id: string; action_type: string; action_summary: string; impact_summary: string; rollback_plan: string; requested_by: string; approved_by: string|null; decision_note?: string|null; status: string; execution_supported: boolean; created_at: string};
type Readiness = {classification: string; frameworks: string[]; evidence: Record<string,number>; verified_control_count: number; limitations: string};
type AgentSpan = {trace_id:string; span_id:string; parent_span_id:string|null; agent_ref:string; phase:string; outcome:string; elapsed_us:number; occurred_at:string; received_at:string};
type CollectorList = {uploads: "mtls_required" | "isolated_development"; collectors: {id: string; name: string; status: "active" | "expired" | "revoked"; needs_action?: boolean; created_at: string; expires_at: string; systems: number; last_report: string | null}[]};
type Policy = {version: number; block_injection: boolean; redact_pii: boolean; description: string};
type AuditEntry = {action: string; target_ref: string; actor_ref: string; occurred_at: string};
type Query = Record<string, string | string[] | undefined>;

type People = Record<string, string>;

function person(subject: string | null | undefined, me: string, people: People) {
  if (!subject) return "unknown";
  if (subject === me) return "you";
  return people[subject] ?? actorLabel(subject);
}

function sentenceCase(text: string) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const findingOutcomes: Record<string, string> = {
  reported: "To review", false_positive: "False positive", accepted_risk: "Risk accepted", verified_resolved: "Resolved",
};
const alertStatuses: Record<string, string> = {open: "Not started", investigating: "Under investigation", closed: "Closed"};
const actionTypes: Record<string, string> = {
  patch_plan: "Patch plan", configuration_hardening: "Configuration hardening", credential_rotation: "Credential rotation", firewall_review: "Firewall review",
};

export async function generateMetadata({params}: {params: Promise<{section: string}>}): Promise<Metadata> {
  const {section} = await params;
  const found = sections.find(x => x.slug === section && x.slug);
  return {title: found ? found.title : "Page not found"};
}

export default async function SectionPage({params, searchParams}: {params: Promise<{section: string}>; searchParams: Promise<Query>}) {
  const {section} = await params;
  const query = await searchParams;
  const found = sections.find(x=>x.slug === section);
  if (!found || !section) notFound();
  // Without a working sign-in, a deep link must land on the explanation page,
  // never on a sign-in endpoint that can only refuse.
  if (!identityConfigured) redirect("/?sign-in=unavailable");
  const session = await auth0.getSession();
  if (!session) redirect(featureSignInPath(found.slug));
  const here = safeReturnPath("/" + found.slug);
  const access = await securityApi<{role: string; organization_name?: string | null; attention?: Attention}>("/v1/overview");
  if (!access.ok) {
    await renewEndedSession(access, here);
    return <WorkspaceAccess title={access.title} message={access.error} requirement={access.requirement} requestAccess={access.requestAccess} returnTo={here} retry={access.status >= 500}/>;
  }
  const role = access.data.role;
  const me = session.user.sub || "";
  const shell = {active: section, name: session.user.name, role, organization: access.data.organization_name, attention: access.data.attention};
  if (!canOpenSection(found, role)) {
    // Keep the workspace around a refusal so the member can carry on elsewhere.
    return <Shell {...shell}><SectionHeader kicker={found.group} icon={found.slug} title={found.title} description="This section is not part of your role."/>
      <div className="panel"><EmptyState heading="Your role can’t open this section" body={`${found.title} is for ${sectionAudience(found)}. You are signed in as ${roleLabel(role)}. Ask an organization owner if you need it.`} action={{href: "/", label: "Go to the overview"}}/></div>
    </Shell>;
  }
  const canReview = hasAnalystAccess(role);
  const q = searchQuery(query.q);
  const named = await securityApi<{people: People}>("/v1/people");
  const people: People = named.ok ? named.data.people : {};
  const descriptions: Record<string,string> = {
    "ai-security": "Test prompts before a model sees them.",
    "ai-agent-traces": "Prompts and tool arguments are never collected.",
    "threat-detection": "Your systems’ signals, newest first.",
    "security-operations": "From first alert to final answer.",
    "assets-endpoints": "Every system that reports in, in one place.",
    "vulnerabilities": "A report is not proof that a system was exploited.",
    "security-upgrades": "A different owner approves or rejects each plan; nothing runs automatically.",
    "compliance-reports": "This is not a compliance assessment or certification.",
    "integrations": "Connect the systems that report to Onesa Security.",
  };
  return <Shell {...shell}><SectionHeader kicker={found.live ? found.group : `${found.group} · Planned`} icon={found.slug} title={found.title} description={descriptions[section] || "This module is planned. It stays switched off until it can show results backed by real evidence."}/>
    {!found.live && <div className="panel"><EmptyState heading="Not available yet" body="Nothing on this page protects, connects to or reports on your systems. It will open once it has been built and independently tested." action={{href: "/", label: "Go to the overview"}}/></div>}
    {section === "ai-security" && <AIPage canEdit={hasAdminAccess(role)}/>}
    {section === "ai-agent-traces" && <AgentTracesPage/>}
    {section === "threat-detection" && <ThreatPage/>}
    {section === "security-operations" && <OperationsPage canReview={canReview} me={me} people={people} q={q} view={viewOf(query, ["open", "closed", "all"])}/>}
    {section === "assets-endpoints" && <AssetsPage q={q}/>}
    {section === "vulnerabilities" && <FindingsPage canReview={canReview} me={me} people={people} q={q} view={viewOf(query, ["to-review", "reviewed", "all"])}/>}
    {section === "security-upgrades" && <UpgradesPage me={me} role={role} people={people}/>}
    {section === "compliance-reports" && <CompliancePage canAudit={canReview} me={me} people={people}/>}
    {section === "integrations" && <IntegrationsPage/>}
  </Shell>;
}

function ExportLink({kind, label}: {kind: string; label: string}) {
  // A plain download link: the route signs the request with the member's own session.
  return <a className="inline-action export-link" href={`/api/export/${kind}`} download>{label}</a>;
}

function NoMatches({q, base}: {q: string; base: string}) {
  return <EmptyState heading="No matches" body={`Nothing in this view matches “${q}”. Check the spelling or try fewer words.`} action={{href: base, label: "Clear the search"}}/>;
}

function viewOf(query: Query, allowed: string[]) {
  const value = typeof query.view === "string" ? query.view : "";
  return allowed.includes(value) ? value : allowed[0];
}

function FilterTabs({label, base, current, tabs, q = ""}: {label: string; base: string; current: string; tabs: {view: string; label: string; count: number}[]; q?: string}) {
  const href = (view?: string) => {
    const params = new URLSearchParams({...(view ? {view} : {}), ...(q ? {q} : {})}).toString();
    return params ? `${base}?${params}` : base;
  };
  return <nav className="filter-tabs" aria-label={label}>{tabs.map((tab, i) =>
    <Link key={tab.view} href={href(i === 0 ? undefined : tab.view)} aria-current={current === tab.view ? "page" : undefined}>
      {tab.label} <span className="tab-count">{tab.count.toLocaleString("en")}</span>
    </Link>)}</nav>;
}

async function AIPage({canEdit}: {canEdit: boolean}) {
  const response = await securityApi<Policy>("/v1/ai/policy");
  return <>
    <GuardrailTester/>
    <div className="panel-grid"><div className="panel"><div className="panel-heading"><div><h2>Your guardrail policy</h2><p>Settings for your organization.</p></div></div>{response.ok ? <><div className="info-list facts"><div><strong>Policy version</strong><span>{response.data.version || "Default"}</span></div><div><strong>Block prompt-injection patterns</strong><span>{response.data.block_injection ? "On" : "Off"}</span></div><div><strong>Mask email addresses</strong><span>{response.data.redact_pii ? "On" : "Off"}</span></div><div><strong>Agent tool requests</strong><span>Always blocked for now</span></div></div>
      {canEdit ? <PolicyEditor version={response.data.version} current={{block_injection: response.data.block_injection, redact_pii: response.data.redact_pii}}/> : <p className="info-text">Only administrators and owners can change this policy.</p>}</> : <ApiWarning failure={response} returnTo="/ai-security"/>}</div>
    <div className="panel"><div className="panel-heading"><div><h2>What the check covers</h2><p>Know its limits before relying on it.</p></div></div><div className="info-list"><div><strong>Checks</strong><span>Known prompt-injection phrases, secret keys and private keys, email addresses</span></div><div><strong>Not covered yet</strong><span>Indirect injection in documents, images, and retrieval sources</span></div><div><strong>Model gateway</strong><span>Only with an approved AI provider configured</span></div><div><strong>Guarantee</strong><span>None: a pass is not proof the text is safe</span></div></div></div></div>
  </>;
}

async function ThreatPage() {
  const response = await securityApi<Event[]>("/v1/events");
  if (!response.ok) return <ApiWarning failure={response} returnTo="/threat-detection"/>;
  const events = [...response.data].sort((a, b) => parseUtc(b.occurred_at).valueOf() - parseUtc(a.occurred_at).valueOf());
  const system = systemNamer(events);
  return <section className="panel"><div className="panel-heading"><div><h2>Event stream</h2><p>The latest 100 events received, ordered by when they happened. Refresh the page for new events.</p></div><span className="label-pill">{plural(events.length, "event")}</span></div>
    {events.length ? <DataTable label="Security events" columns={["Event", "System", "Subject", "Happened", "Event ID"]} rows={events.map(e => ({key: e.id, cells: [
      <><strong>{eventTypeLabel(e.event_type)}</strong><small className="table-sub mono">{e.event_type}</small></>, system(e) || "Unknown", e.subject_ref, formatWhen(e.occurred_at), <span className="mono">{e.id.slice(0, 8)}</span>]}))}/> : <EmptyState heading="No events yet" body="Events appear here once an enrolled collector reports them. An empty stream does not mean your systems are safe."/>}</section>;
}

async function OperationsPage({canReview, me, view, people, q}: {canReview: boolean; me: string; view: string; people: People; q: string}) {
  const [response, events] = await Promise.all([securityWorkQueue<Alert[]>("/v1/alerts"), securityApi<Event[]>("/v1/events")]);
  if (!response.ok) return <ApiWarning failure={response} returnTo="/security-operations"/>;
  const known = new Map((events.ok ? events.data : []).map(e => [e.id, e]));
  const system = systemNamer([...response.data.flatMap(a => a.systems ?? []), ...known.values()]);
  const found = response.data.filter(a => matches(q, [a.title, ...(a.systems ?? []).flatMap(s => [s.asset_label, s.asset_ref]), a.subject_ref, a.rule_id, a.severity, alertStatuses[a.status] ?? a.status, a.disposition, a.explanation]));
  const active = found.filter(a => a.status !== "closed");
  const closed = found.filter(a => a.status === "closed");
  const shown = [...(view === "closed" ? closed : view === "all" ? found : active)].sort((a, b) =>
    Number(a.status === "closed") - Number(b.status === "closed") || severityRank(a.severity) - severityRank(b.severity)
    || parseUtc(b.created_at).valueOf() - parseUtc(a.created_at).valueOf());
  return <>{!canReview && <RoleNote>You have view-only access. Analysts, administrators and owners investigate and close alerts.</RoleNote>}
    <section className="panel"><div className="panel-heading"><div><h2>Alerts</h2><p>The latest 100 alerts plus up to 100 that need action, most severe first. CSV includes the latest 100.</p></div>{response.data.length > 0 && <ExportLink kind="alerts" label="Download CSV"/>}</div>
    {response.data.length > 0 && <SearchForm action="/security-operations" label="Search alerts" q={q} view={view === "open" ? undefined : view} placeholder="Title, system or rule"/>}
    <FilterTabs label="Filter alerts" base="/security-operations" current={view} q={q} tabs={[{view: "open", label: "Needs action", count: active.length}, {view: "closed", label: "Closed", count: closed.length}, {view: "all", label: "All", count: found.length}]}/>
    {q && !shown.length ? <NoMatches q={q} base={view === "open" ? "/security-operations" : `/security-operations?view=${view}`}/> : shown.length ? <div className="case-list">{shown.map(a=>{ const systems = alertSystems(a, system); return <article className="case" key={a.id} aria-labelledby={`alert-${a.id}`}><div className="case-info"><div className="case-tags"><span className={`severity ${a.severity}`}>{sentenceCase(a.severity)}</span><span className="status-tag">{alertStatuses[a.status] ?? a.status}</span><span className="type-label">{a.rule_id}</span></div><h3 id={`alert-${a.id}`}>{a.title}</h3><p>{a.explanation}</p>{systems && <p><strong>{systems.label}:</strong> {systems.names}</p>}<div className="case-meta"><span>Subject: {a.subject_ref}</span><span>Raised {formatWhen(a.created_at)}</span>{a.assigned_to && <span>Investigator: {person(a.assigned_to, me, people)}</span>}</div>
      <details className="evidence"><summary>Show {plural(a.event_ids.length, "evidence event")}</summary><ul>{a.event_ids.map(id => { const e = known.get(id); return <li key={id}>{e ? <><strong>{eventTypeLabel(e.event_type)}</strong> · {system(e) && `${system(e)} · `}{e.subject_ref} · {formatUtc(e.occurred_at)}</> : <>Older event, not in the latest 100</>} <span className="mono">{id.slice(0, 8)}</span></li>; })}</ul><Link href="/threat-detection">Open the event stream</Link></details>
      {a.disposition && <p className="disposition"><strong>Outcome:</strong> {a.disposition}</p>}</div>{canReview && <AlertAction id={a.id} status={a.status} assignedTo={a.assigned_to} me={me}/>}</article>; })}</div>
    : view === "open" && response.data.length ? <EmptyState heading="No open alerts in this view" body="Closed alerts are available in the history." action={{href: "/security-operations?view=closed", label: "See closed alerts"}}/>
    : view === "closed" && response.data.length ? <EmptyState heading="No closed alerts in this view" body="Switch to Needs action to see active alerts." action={{href: "/security-operations", label: "Review active alerts"}}/>
    : <EmptyState heading="No alerts" body="Alerts appear here when detection rules match events your collectors report. No alerts is not proof that nothing is wrong."/>}</section></>;
}

const collectorStatus: Record<string, string> = {active: "Active", expired: "Expired", revoked: "Revoked"};

async function IntegrationsPage() {
  const response = await securityApi<CollectorList>("/v1/collectors");
  if (!response.ok) return <ApiWarning failure={response} returnTo="/integrations"/>;
  const {uploads} = response.data;
  const due = (c: CollectorList["collectors"][number]) => Number(c.needs_action === true); // An older API does not say.
  const collectors = [...response.data.collectors].sort((a, b) => due(b) - due(a));
  const active = collectors.filter(c => c.status === "active").length;
  return <>
    <section className="panel" aria-labelledby="add-collector-heading">
      <div className="panel-heading"><div><h2 id="add-collector-heading">Add a collector</h2><p>Each system that reports in uses its own credential. It is valid for 7 days, and you can revoke it at any time.</p></div></div>
      {uploads === "mtls_required"
        ? <p className="notice" role="note">Uploads also need a verified certificate (mTLS) connection. Until Onesa opens that connection for your organization, collectors you add here cannot send data yet.</p>
        : <p className="notice info" role="note">Isolated development setup: collectors can send data without a certificate connection.</p>}
      <CollectorEnroll/>
    </section>
    <section className="panel" aria-labelledby="collectors-heading">
      <div className="panel-heading"><div><h2 id="collectors-heading">Collectors</h2><p>{collectors.some(due) ? "The latest 200 plus up to 200 to replace or revoke, which come first." : "The latest 200, newest first."} Credentials are never shown again after they are created.</p></div><span className="label-pill">{active} active</span></div>
      {collectors.length ? <ul className="collector-list">{collectors.map(c => <li key={c.id} className="collector-item">
        <div className="collector-main"><strong>{c.name}</strong><span className={`status-tag ${c.status}`}>{collectorStatus[c.status]}</span>{c.needs_action && <span className="status-tag due">Replace or revoke</span>}</div>
        <div className="collector-facts"><span>{plural(c.systems, "system")} reported</span><span>Last report: {c.last_report ? formatWhen(c.last_report) : "none yet"}</span><span>{c.status === "revoked" ? "Revoked" : c.status === "expired" ? `Expired ${formatUtc(c.expires_at)}` : `Expires ${formatUtc(c.expires_at)}`}</span></div>
        {c.status !== "revoked" && <CollectorRevoke id={c.id} name={c.name} ended={c.status === "expired"}/>}
      </li>)}</ul> : <EmptyState heading="No collectors yet" body="Add a collector above for each system you want Onesa Security to watch."/>}
    </section>
  </>;
}

async function AssetsPage({q}: {q: string}) {
  const response = await securitySystems<Asset[]>();
  if (!response.ok) return <ApiWarning failure={response} returnTo="/assets-endpoints"/>;
  const mark = (a: Asset) => a.state && systemMarks[a.state];
  const quiet = (a: Asset) => Number(a.state === "quiet");
  const shown = response.data.filter(a => matches(q, [a.label, a.external_ref, a.category, a.os_family, mark(a)]))
    .sort((a, b) => quiet(b) - quiet(a));
  return <section className="panel"><div className="panel-heading"><div><h2>Reported systems</h2><p>{response.data.some(quiet)
    ? "The latest 100 plus up to 100 quiet systems. Quiet ones come first: they have not reported for more than 24 hours." : "The latest 100, most recently reported first."}</p></div><span className="label-pill">{q && `${countSystems(shown).toLocaleString("en")} of `}{plural(countSystems(response.data), "system")}</span></div>
    {response.data.length > 0 && <SearchForm action="/assets-endpoints" label="Search systems" q={q} placeholder="Name, ID or type"/>}
    {q && !shown.length ? <NoMatches q={q} base="/assets-endpoints"/> : shown.length ? <DataTable label="Reported systems" columns={["System", "Type", "Operating system", "Last reported"]} rows={shown.map(a => ({key: a.id, cells: [
      <><strong>{a.label}</strong>{mark(a) && <> <span className={`status-tag ${a.state}`}>{mark(a)}</span></>}<small className="table-sub">{a.external_ref}</small></>, sentenceCase(a.category), a.os_family ? sentenceCase(a.os_family) : "Unknown", formatWhen(a.last_seen)]}))}/> : <EmptyState heading="No systems reported yet" body="A system appears here once an administrator enrolls a collector on it and the collector reports in. The Linux collector is a developer preview."/>}</section>;
}

async function FindingsPage({canReview, me, view, people, q}: {canReview: boolean; me: string; view: string; people: People; q: string}) {
  const response = await securityWorkQueue<Finding[]>("/v1/findings");
  if (!response.ok) return <ApiWarning failure={response} returnTo="/vulnerabilities"/>;
  const system = systemNamer(response.data);
  const found = response.data.filter(f => matches(q, [f.title, f.asset_label, f.asset_ref, f.cve_id, f.category, f.severity, f.source, f.evidence_ref]));
  const toReview = found.filter(f => f.status === "reported");
  const reviewed = found.filter(f => f.status !== "reported");
  const shown = [...(view === "reviewed" ? reviewed : view === "all" ? found : toReview)].sort((a, b) =>
    Number(a.status !== "reported") - Number(b.status !== "reported") || severityRank(a.severity) - severityRank(b.severity)
    || parseUtc(b.last_seen).valueOf() - parseUtc(a.last_seen).valueOf());
  return <>{!canReview && <RoleNote>You have view-only access. Analysts, administrators and owners record review outcomes.</RoleNote>}
    <section className="panel"><div className="panel-heading"><div><h2>Weaknesses</h2><p>The latest 100 reports plus up to 100 awaiting review, most severe first. CSV includes the latest 100. A report does not confirm exploitation or that a CVE applies.</p></div>{response.data.length > 0 && <ExportLink kind="findings" label="Download CSV"/>}</div>
    {response.data.length > 0 && <SearchForm action="/vulnerabilities" label="Search weaknesses" q={q} view={view === "to-review" ? undefined : view} placeholder="Title, system or CVE"/>}
    <FilterTabs label="Filter weaknesses" base="/vulnerabilities" current={view} q={q} tabs={[{view: "to-review", label: "To review", count: toReview.length}, {view: "reviewed", label: "Reviewed", count: reviewed.length}, {view: "all", label: "All", count: found.length}]}/>
    {q && !shown.length ? <NoMatches q={q} base={view === "to-review" ? "/vulnerabilities" : `/vulnerabilities?view=${view}`}/> : shown.length ? <div className="case-list">{shown.map(f=><article className="case" key={f.id} aria-labelledby={`finding-${f.id}`}><div className="case-info"><div className="case-tags"><span className={`severity ${f.severity}`}>{sentenceCase(f.severity)}</span><span className="status-tag">{findingOutcomes[f.status] ?? f.status}</span><span className="type-label">{sentenceCase(f.category)}</span></div><h3 id={`finding-${f.id}`}>{f.title}</h3><div className="case-meta"><span>System: {system(f)}</span><span>{f.cve_id || "No CVE reported"}</span><span>Evidence: {f.evidence_ref}</span><span>Last reported {formatWhen(f.last_seen)}</span></div>{f.verified_by && <p className="disposition">Reviewed by {person(f.verified_by, me, people)}</p>}</div>{canReview && <FindingAction id={f.id} title={f.title} reviewed={f.status !== "reported"}/>}</article>)}</div>
    : view === "to-review" && response.data.length ? <EmptyState heading="No pending reviews in this view" body="A new report returns a weakness to this queue." action={{href: "/vulnerabilities?view=reviewed", label: "See reviewed weaknesses"}}/>
    : view === "reviewed" && response.data.length ? <EmptyState heading="No reviewed weaknesses in this view" body="Open the review queue to see pending reports." action={{href: "/vulnerabilities", label: "See pending reviews"}}/>
    : <EmptyState heading="No weaknesses reported" body="Weaknesses appear here when enrolled collectors report them. None reported is not proof that your systems have none."/>}</section></>;
}

async function UpgradesPage({me, role, people}: {me: string; role: string; people: People}) {
  const [findings, proposals] = await Promise.all([securityWorkQueue<Finding[]>("/v1/findings"), securityWorkQueue<Proposal[]>("/v1/remediation-proposals")]);
  if (!findings.ok) return <ApiWarning failure={findings} returnTo="/security-upgrades"/>;
  if (!proposals.ok) return <ApiWarning failure={proposals} returnTo="/security-upgrades"/>;
  const canReview = hasAnalystAccess(role);
  const isOwner = role === "owner";
  const titles = new Map(findings.data.map(f => [f.id, f.title]));
  const pending = proposals.data.filter(p => p.status === "pending");
  const decided = proposals.data.filter(p => p.status !== "pending");
  const open = findings.data.filter(f => f.status === "reported").sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  const card = (p: Proposal) => {
    const waitsForMe = isOwner && p.status === "pending" && p.requested_by !== me;
    return <article className="case" key={p.id} aria-labelledby={`plan-${p.id}`}><div className="case-info"><div className="case-tags">{waitsForMe && <span className="severity high">Your decision</span>}<span className="status-tag">{p.status === "pending" ? "Waiting for an owner" : p.status === "approved" ? "Approved" : "Rejected"}</span><span className="type-label">{actionTypes[p.action_type] ?? p.action_type}</span></div>
      <h3 id={`plan-${p.id}`}>{p.action_summary}</h3>
      <p><strong>Fixes:</strong> {titles.get(p.finding_id) ?? "A weakness outside the current list"}</p>
      <p><strong>Impact:</strong> {p.impact_summary}</p><p><strong>Rollback:</strong> {p.rollback_plan}</p>
      <div className="case-meta"><span>Proposed by {person(p.requested_by, me, people)}</span><span>{formatWhen(p.created_at)}</span><span>Nothing runs automatically</span></div>
      {p.status !== "pending" && <p className="disposition">{p.status === "approved" ? "Approved" : "Rejected"} by {person(p.approved_by, me, people)}{p.decision_note ? ": " + p.decision_note : ""}</p>}</div>
      {isOwner && <ProposalDecision id={p.id} status={p.status} ownRequest={p.requested_by === me}/>}</article>;
  };
  return <>{!canReview ? <RoleNote>You have view-only access. Analysts propose fix plans and organization owners decide them.</RoleNote>
      : !isOwner && <RoleNote>Organization owners decide plans; a plan’s author can never approve it.</RoleNote>}
    <section className="panel"><div className="panel-heading"><div><h2>Waiting for a decision</h2><p>Up to 100 pending plans. {isOwner ? "Approve or reject plans other members proposed. Approving needs a multi-factor check from the last 5 minutes." : "A different organization owner approves or rejects each plan."}</p></div><span className="label-pill">{plural(pending.length, "plan")}</span></div>
      {pending.length ? <div className="case-list">{pending.map(card)}</div> : <EmptyState heading="No plans waiting" body={canReview ? "Propose a plan for a reported weakness below." : "Plans appear here when analysts propose them."}/>}
    </section>
    {canReview && <ProposalCreator findings={open.map(f=>({id:f.id,title:f.title,severity:f.severity}))} startOpen={pending.length === 0}/>}
    {decided.length > 0 && <section className="panel"><div className="panel-heading"><div><h2>Decided plans</h2><p>Approval records the decision only. Changes are made outside Onesa Security.</p></div><span className="label-pill">{plural(decided.length, "plan")}</span></div><div className="case-list">{decided.map(card)}</div></section>}
  </>;
}

async function CompliancePage({canAudit, me, people}: {canAudit: boolean; me: string; people: People}) {
  const [response, audit] = await Promise.all([securityApi<Readiness>("/v1/compliance/readiness"), canAudit ? securityApi<AuditEntry[]>("/v1/audit") : Promise.resolve(null)]);
  if (!response.ok) return <ApiWarning failure={response} returnTo="/compliance-reports"/>;
  return <><Warning>These are counts of recorded evidence, not a compliance assessment or certification. {response.data.limitations}.</Warning><section className="panel"><div className="panel-heading"><div><h2>Recorded evidence</h2><p>Counts only. They do not show that a control works.</p></div></div>
  <div className="info-list facts">{Object.entries(response.data.evidence).map(([key,value])=><div key={key}><strong>{sentenceCase(key.replaceAll("_"," "))}</strong><span>{value.toLocaleString("en")}</span></div>)}<div><strong>Verified controls</strong><span>{response.data.verified_control_count} (no independent audit yet)</span></div></div>
  <h3 className="panel-subheading">Frameworks to assess against later</h3><p>{response.data.frameworks.join(" · ")}</p><p className="info-text">An independent assessment and a documented evidence mapping are needed before any compliance statement.</p></section>
  <section className="panel"><div className="panel-heading"><div><h2>Audit trail</h2><p>Who did what in this workspace, newest first.</p></div>{audit?.ok && <div className="panel-actions"><span className="label-pill">Latest {plural(Math.min(audit.data.length, 25), "entry", "entries")}</span>{audit.data.length > 0 && <ExportLink kind="audit" label="Download CSV"/>}</div>}</div>
    {!canAudit ? <p className="info-text">The audit trail is available to analysts, administrators and owners.</p>
      : !audit?.ok ? <ApiWarning failure={audit ?? {ok: false, status: 503, error: "The audit trail could not be loaded."}} returnTo="/compliance-reports"/>
      : audit.data.length ? <DataTable label="Audit trail" columns={["What happened", "Who", "When", "Record"]} rows={audit.data.slice(0, 25).map((e, i) => ({key: String(i), cells: [
        auditActionLabel(e.action), e.actor_ref === me ? "You" : person(e.actor_ref, me, people), formatWhen(e.occurred_at), <span className="mono">{e.target_ref.slice(0, 12)}</span>]}))}/>
      : <p className="info-text">No activity has been recorded yet.</p>}
  </section></>;
}

async function AgentTracesPage() {
  const response = await securityApi<AgentSpan[]>("/v1/ai/agent-traces");
  if (!response.ok) return <ApiWarning failure={response} returnTo="/ai-agent-traces"/>;
  return <AgentTraceLive initial={response.data}/>;
}
