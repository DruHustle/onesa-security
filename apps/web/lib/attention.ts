// What needs attention, derived from the queues the API already returns (up to 100 open items per queue)
// and from what has stopped reporting.
import {formatUtc, parseUtc, plural, severityRank, timeSpan} from "./format";
import {listNames} from "./systems";

export type AttentionAlert = {status: string; severity: string};
export type AttentionFinding = {status: string; severity: string};
export type AttentionProposal = {status: string; requested_by: string};
type Summary<T> = {count: number; latest: T[]};
type EndingCollector = {id: string; name: string; expires_at: string; last_report: string | null};
/** The API compares every time with its own clock, which also stamped the reports; checked_at is that clock. */
export type ReportingStatus = {
  checked_at: string; systems: number; systems_reporting: number;
  quiet_systems: Summary<{asset_ref: string; asset_label: string; last_seen: string}>;
  collectors: {ended: Summary<EndingCollector>; ending: Summary<EndingCollector>} | null;
};
export type AttentionItem = {key: string; title: string; detail: string; action: string; href: string; tone: "critical" | "high" | "normal"};

function tone(severities: string[]): AttentionItem["tone"] {
  const top = Math.min(...severities.map(severityRank), 4);
  return top === 0 ? "critical" : top === 1 ? "high" : "normal";
}

// Name every known level ("1 medium", not "1 other"): a lone medium alert
// summarised as "1 not started · 1 other" read like two alerts.
const LEVELS = ["critical", "high", "medium", "low"];
function bySeverity(severities: string[]) {
  const counts = LEVELS.map(level => [level, severities.filter(s => s === level).length] as const);
  const unrated = severities.filter(s => !LEVELS.includes(s)).length;
  return [...counts.filter(([, n]) => n).map(([level, n]) => `${n} ${level}`), unrated && `${unrated} unrated`].filter(Boolean).join(" · ");
}

// "web-1, web-2, db-1 and 4 more": a long list stays one calm line.
function namesOf({count, latest}: Summary<unknown>, names: string[]) {
  return listNames(count > latest.length ? [...names, `${(count - latest.length).toLocaleString("en")} more`] : names);
}

// Silence must never look like "all fine": one line for quiet systems, one each for collectors that ended or end soon.
function silence({checked_at: now, quiet_systems: quiet, collectors}: ReportingStatus): AttentionItem[] {
  const items: AttentionItem[] = [];
  if (quiet.count === 1) {
    const [system] = quiet.latest;
    items.push({key: "quiet", tone: "high", action: "View system", href: "/assets-endpoints",
      title: `${system.asset_label} has not reported for ${timeSpan(system.last_seen, now) || "more than 24 hours"}`,
      detail: `Last report ${formatUtc(system.last_seen)}. Check that it is switched on and that its collector still runs.`});
  } else if (quiet.count) {
    items.push({key: "quiet", tone: "high", action: "View systems", href: "/assets-endpoints",
      title: `${quiet.count.toLocaleString("en")} systems have not reported for more than 24 hours`,
      detail: `${namesOf(quiet, quiet.latest.map(s => s.asset_label))}. Check that they are switched on and that their collectors still run.`});
  }
  // Only administrators receive these: they alone can add and revoke collectors.
  const ended = collectors?.ended, ending = collectors?.ending;
  const link = {action: "Open Integrations", href: "/integrations"};
  if (ended?.count === 1) {
    const [collector] = ended.latest;
    items.push({key: "ended", tone: "high", ...link, title: `Collector “${collector.name}” has ended`,
      detail: `Ended ${formatUtc(collector.expires_at)}${collector.last_report ? "" : " and never reported a system"}. Add a new collector to replace it, or revoke it if you no longer need it.`});
  } else if (ended?.count) {
    items.push({key: "ended", tone: "high", ...link, title: `${ended.count.toLocaleString("en")} collectors have ended`,
      detail: `${namesOf(ended, ended.latest.map(c => `“${c.name}”`))}. Add new collectors to replace them, or revoke the ones you no longer need.`});
  }
  if (ending?.count === 1) {
    const [collector] = ending.latest;
    items.push({key: "ending", tone: "normal", ...link, title: `Collector “${collector.name}” ends ${endsIn(collector.expires_at, now)}`,
      detail: `Ends ${formatUtc(collector.expires_at)}${collector.last_report ? "" : " and has not reported a system yet"}. Add a new collector before then to replace it.`});
  } else if (ending?.count) {
    items.push({key: "ending", tone: "normal", ...link, title: `${ending.count.toLocaleString("en")} collectors end within 2 days`,
      detail: `${namesOf(ending, ending.latest.map(c => `“${c.name}”`))}. Add new collectors before then to replace them.`});
  }
  return items;
}

function endsIn(expires: string, now: string) {
  const hours = Math.floor((parseUtc(expires).valueOf() - parseUtc(now).valueOf()) / 3_600_000);
  return hours >= 36 ? "in 2 days" : hours >= 1 ? `in ${plural(hours, "hour")}` : "in less than an hour";
}

/** What an empty list may claim: it never means that all is well when nothing reports. */
export function nothingOpen({systems_reporting}: ReportingStatus) {
  return systems_reporting ? "No open work appears in these queues, and no watched system has gone quiet."
    : "No open work appears in these queues. No system is reporting to this workspace right now, so this does not mean that all is well.";
}

export function attentionItems({alerts, findings, proposals, reporting = null, role, me}: {
  alerts: AttentionAlert[]; findings: AttentionFinding[]; proposals: AttentionProposal[]; reporting?: ReportingStatus | null; role: string; me: string;
}): AttentionItem[] {
  const items: AttentionItem[] = [];
  const active = alerts.filter(a => a.status !== "closed");
  if (active.length) {
    const notStarted = active.filter(a => a.status === "open").length;
    const investigating = active.length - notStarted;
    items.push({
      key: "alerts", tone: tone(active.map(a => a.severity)),
      title: `${plural(active.length, "alert")} ${active.length === 1 ? "needs" : "need"} action`,
      detail: [notStarted && `${notStarted} not started`, investigating && `${investigating} under investigation`, bySeverity(active.map(a => a.severity))].filter(Boolean).join(" · "),
      action: "Review alerts", href: "/security-operations",
    });
  }
  const toReview = findings.filter(f => f.status === "reported");
  if (toReview.length) {
    items.push({
      key: "findings", tone: tone(toReview.map(f => f.severity)),
      title: `${plural(toReview.length, "weakness", "weaknesses")} to review`,
      detail: bySeverity(toReview.map(f => f.severity)),
      action: "Review weaknesses", href: "/vulnerabilities",
    });
  }
  if (reporting) items.push(...silence(reporting));
  const pending = proposals.filter(p => p.status === "pending");
  if (pending.length && role === "owner") {
    const forMe = pending.filter(p => p.requested_by !== me).length;
    const mine = pending.length - forMe;
    if (forMe) items.push({key: "decide", tone: "high", title: `${plural(forMe, "fix plan")} ${forMe === 1 ? "waits" : "wait"} for your decision`,
      detail: "Approving or rejecting needs a fresh multi-factor check.", action: "Decide", href: "/security-upgrades"});
    if (mine) items.push({key: "mine", tone: "normal", title: `${plural(mine, "plan")} you proposed ${mine === 1 ? "waits" : "wait"} for another owner`,
      detail: "A different organization owner must approve or reject it.", action: "View plans", href: "/security-upgrades"});
  } else if (pending.length) {
    items.push({key: "pending", tone: "normal", title: `${plural(pending.length, "fix plan")} ${pending.length === 1 ? "waits" : "wait"} for an owner`,
      detail: "Only an organization owner can approve or reject a plan.", action: "View plans", href: "/security-upgrades"});
  }
  return items;
}
