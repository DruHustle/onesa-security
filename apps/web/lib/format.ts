// Display helpers shared by server pages and client components.

// API timestamps are UTC. PostgreSQL returns an explicit offset; a value without one
// (for example from an older proxy or SQLite fixture) is still UTC, never server-local.
export function parseUtc(value: string) {
  const explicit = /(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  return new Date(explicit ? value : value + "Z");
}

export function formatUtc(value: string) {
  const d = parseUtc(value);
  return Number.isNaN(d.valueOf()) ? "Unknown time"
    : d.toLocaleString("en-GB", {dateStyle: "medium", timeStyle: "short", timeZone: "UTC"}) + " UTC";
}

/** "just now", "12 min ago", "3 h ago", "2 days ago"; empty for future or unknown times. */
export function timeAgo(value: string, now: Date = new Date()) {
  const d = parseUtc(value);
  const seconds = (now.valueOf() - d.valueOf()) / 1000;
  if (Number.isNaN(seconds) || seconds < -60) return "";
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  const days = Math.floor(hours / 24);
  return days < 30 ? `${days} days ago` : "";
}

/** UTC time with a relative hint for triage, for example "10 Dec 2026, 13:56 UTC · 12 min ago". */
export function formatWhen(value: string, now: Date = new Date()) {
  const ago = timeAgo(value, now);
  return ago ? `${formatUtc(value)} · ${ago}` : formatUtc(value);
}

/** A length of time in words: "25 hours", "3 days". Empty when it cannot be told. */
export function timeSpan(from: string, to: string) {
  const hours = Math.floor((parseUtc(to).valueOf() - parseUtc(from).valueOf()) / 3_600_000);
  if (!(hours >= 1)) return "";
  return hours < 48 ? plural(hours, "hour") : plural(Math.floor(hours / 24), "day");
}

export function plural(count: number, singular: string, pluralForm = singular + "s") {
  return `${count.toLocaleString("en")} ${count === 1 ? singular : pluralForm}`;
}

const eventTypes: Record<string, string> = {
  "auth.failure": "Failed sign-in",
  "auth.success": "Successful sign-in",
  "iam.privilege_change": "Privilege change",
  "endpoint.persistence": "Persistence on endpoint",
  "host.posture": "Host posture report",
};
export function eventTypeLabel(type: string) {
  return eventTypes[type] ?? type;
}

/** A record's author without a known name. Collectors are listed by a short ID, as elsewhere in the app. */
export function actorLabel(ref: string) {
  const collector = /^collector:([0-9a-f]{8})-[0-9a-f-]{27}$/.exec(ref);
  return collector ? `Collector ${collector[1]}` : ref;
}

// The steps and results the agent-trace API accepts, in plain words.
const agentWords: Record<string, string> = {
  inference: "Model call", retrieval: "Retrieval", planning: "Planning", policy: "Policy check", tool_review: "Tool review", response: "Response",
  success: "Succeeded", denied: "Denied", error: "Failed", timeout: "Timed out",
};
export function agentStepLabel(value: string) {
  return agentWords[value] ?? value;
}

const severityOrder: Record<string, number> = {critical: 0, high: 1, medium: 2, low: 3};
export function severityRank(severity: string) {
  return severityOrder[severity] ?? 4;
}

const auditActions: Record<string, string> = {
  "alert.status_changed": "Changed an alert’s status",
  "finding.verified_false_positive": "Reviewed a weakness: false positive",
  "finding.verified_accepted_risk": "Reviewed a weakness: risk accepted",
  "finding.verified_verified_resolved": "Reviewed a weakness: resolved",
  "remediation.proposed": "Proposed a fix plan",
  "remediation.approved": "Approved a fix plan",
  "remediation.rejected": "Rejected a fix plan",
  "collector.created": "Enrolled a collector",
  "collector.revoked": "Revoked a collector",
  "membership.created": "Added a member",
  "ai.policy_updated": "Changed the AI guardrail policy",
  "ai.inspected.allow": "Ran an AI check: allowed",
  "ai.inspected.redact": "Ran an AI check: masked details",
  "ai.inspected.block": "Ran an AI check: blocked",
  "ai.gateway_blocked": "AI gateway blocked a request",
  "ai.gateway_completed": "AI gateway answered a request",
  "ai.output_blocked": "AI gateway blocked a model answer",
  "ai.agent_span_recorded": "Recorded an AI agent step",
  "ai.collector_span_recorded": "A collector recorded an AI agent step",
};
export function auditActionLabel(action: string) {
  return auditActions[action] ?? action.replaceAll("_", " ").replaceAll(".", " · ");
}

export type GuardrailDecision = "Allow" | "Block" | "Redact" | "Review" | "Escalate";
const decisions: Record<GuardrailDecision, string> = {
  Allow: "Allowed",
  Redact: "Allowed with details masked",
  Block: "Blocked",
  Review: "Needs a person to review",
  Escalate: "Escalated for review",
};
const reasons: Record<string, string> = {
  BASELINE_ACCEPTED: "The pattern checks found nothing to stop. This is not a guarantee that the text is safe.",
  EMAIL_REDACTED: "Email addresses were masked before the text would reach a model.",
  INJECTION_PATTERN: "The text looks like an attempt to override the AI’s instructions (prompt injection).",
  CREDENTIAL_DETECTED: "The text contains what looks like a secret key or password. Remove it and rotate the secret if it is real.",
  TOOL_EXECUTION_NOT_ENABLED: "Agents may not run tools through Onesa Security yet, so every tool request is blocked.",
  GUARDRAIL_EXECUTION_BUDGET_EXCEEDED: "The check took too long, so the text was blocked to stay safe. Try a shorter text.",
};
export function guardrailOutcome(decision: GuardrailDecision, reasonCode: string) {
  return {
    heading: decisions[decision] ?? decision,
    explanation: reasons[reasonCode] ?? "The guardrail policy decided this outcome.",
  };
}
