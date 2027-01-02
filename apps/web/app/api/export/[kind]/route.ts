import {NextRequest, NextResponse} from "next/server";
import {auth0, identityConfigured} from "../../../../lib/auth0";
import {securityApi} from "../../../../lib/server-api";
import {toCsv, type Column} from "../../../../lib/csv";
import {alertSystemsCell, type SystemRef} from "../../../../lib/systems";

type Alert = {systems?: SystemRef[]; systems_limited?: boolean; unnamed_events?: boolean; id: string; created_at: string; severity: string; status: string; title: string; subject_ref: string; rule_id: string; assigned_to: string | null; disposition: string | null};
type Finding = {asset_label?: string | null; id: string; last_seen: string; severity: string; status: string; title: string; asset_ref: string; cve_id: string | null; category: string; evidence_ref: string; source: string; verified_by: string | null};
type AuditEntry = {occurred_at: string; action: string; actor_ref: string; target_ref: string};

// Each export is exactly what the API returns to this member (the latest 100); the API decides who may read it.
const exports = {
  alerts: {path: "/v1/alerts", columns: (alerts: Alert[]) => [
    {header: "Raised (UTC)", value: r => r.created_at}, {header: "Severity", value: r => r.severity}, {header: "Status", value: r => r.status},
    {header: "Alert", value: r => r.title}, {header: "Subject", value: r => r.subject_ref}, {header: "Rule", value: r => r.rule_id},
    {header: "Investigator", value: r => r.assigned_to}, {header: "Outcome", value: r => r.disposition}, {header: "Alert ID", value: r => r.id},
    {header: "Systems", value: alertSystemsCell(alerts)},
  ] as Column<Alert>[]},
  findings: {path: "/v1/findings", columns: () => [
    {header: "Last reported (UTC)", value: r => r.last_seen}, {header: "Severity", value: r => r.severity}, {header: "Status", value: r => r.status},
    {header: "Weakness", value: r => r.title}, {header: "System", value: r => r.asset_ref}, {header: "CVE", value: r => r.cve_id},
    {header: "Category", value: r => r.category}, {header: "Evidence", value: r => r.evidence_ref}, {header: "Source", value: r => r.source},
    {header: "Reviewed by", value: r => r.verified_by}, {header: "Weakness ID", value: r => r.id},
    {header: "System name", value: r => r.asset_label},
  ] as Column<Finding>[]},
  audit: {path: "/v1/audit", columns: () => [
    {header: "When (UTC)", value: r => r.occurred_at}, {header: "Action", value: r => r.action},
    {header: "Who", value: r => r.actor_ref}, {header: "Record", value: r => r.target_ref},
  ] as Column<AuditEntry>[]},
} as const;

function plain(status: number, message: string) {
  return new NextResponse(message, {status, headers: {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}});
}

export async function GET(_req: NextRequest, context: {params: Promise<{kind: string}>}) {
  const {kind} = await context.params;
  if (!(kind in exports)) return plain(404, "Not found");
  if (!identityConfigured) return plain(503, "Onesa Security sign-in is not configured.");
  if (!(await auth0.getSession())) return plain(401, "Your Onesa session has ended. Sign in again, then download the file.");
  const spec = exports[kind as keyof typeof exports];
  const result = await securityApi<unknown[]>(spec.path);
  if (!result.ok) return plain(result.status, result.error);
  const csv = toCsv(result.data as never[], spec.columns(result.data as never[]) as Column<never>[]);
  const day = new Date().toISOString().slice(0, 10);
  return new NextResponse(csv, {headers: {
    "Content-Type": "text/csv; charset=utf-8",
    "Content-Disposition": `attachment; filename="onesa-security-${kind}-${day}.csv"`,
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
  }});
}
