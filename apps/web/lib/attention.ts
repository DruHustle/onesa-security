// What needs attention, derived from the queues the API already returns (up to 100 open items per queue).
import {plural, severityRank} from "./format";

export type AttentionAlert = {status: string; severity: string};
export type AttentionFinding = {status: string; severity: string};
export type AttentionProposal = {status: string; requested_by: string};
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

export function attentionItems({alerts, findings, proposals, role, me}: {
  alerts: AttentionAlert[]; findings: AttentionFinding[]; proposals: AttentionProposal[]; role: string; me: string;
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
