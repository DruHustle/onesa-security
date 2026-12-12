export const sections = [
  {slug: "", title: "Security Overview", short: "Overview", group: "Monitor", live: true},
  {slug: "ai-security", title: "AI Security", short: "AI Security", group: "Monitor", live: true},
  {slug: "ai-agent-traces", title: "AI Agent Traces", short: "Agent Traces", group: "Monitor", live: true},
  {slug: "threat-detection", title: "Threat Detection", short: "Threat Detection", group: "Monitor", live: true},
  {slug: "security-operations", title: "Security Operations", short: "Security Operations", group: "Respond", live: true},
  {slug: "assets-endpoints", title: "Assets & Endpoints", short: "Assets & Endpoints", group: "Respond", live: true},
  {slug: "vulnerabilities", title: "Vulnerabilities", short: "Vulnerabilities", group: "Respond", live: true},
  {slug: "cloud-app-security", title: "Cloud & App Security", short: "Cloud & App Security", group: "Assess", live: false},
  {slug: "security-upgrades", title: "Security Upgrades", short: "Security Upgrades", group: "Assess", live: true},
  {slug: "compliance-reports", title: "Compliance & Reports", short: "Compliance & Reports", group: "Assess", live: true},
  {slug: "integrations", title: "Integrations", short: "Integrations", group: "Manage", live: false},
  {slug: "administration", title: "Administration", short: "Administration", group: "Manage", live: false},
] as const;

export function featureSignInPath(section: (typeof sections)[number]["slug"]) {
  return "/auth/login?" + new URLSearchParams({returnTo: "/" + section});
}

export function isWorkspaceRole(role: unknown): role is "viewer" | "analyst" | "admin" | "owner" {
  return role === "viewer" || role === "analyst" || role === "admin" || role === "owner";
}

export function canOpenSection(section: (typeof sections)[number], role: unknown) {
  if (!isWorkspaceRole(role)) return false;
  if (section.slug === "ai-agent-traces") return hasAnalystAccess(role);
  return section.group !== "Manage" || role === "admin" || role === "owner";
}

export function hasAdminAccess(role: string) {
  return role === "admin" || role === "owner";
}

export function hasAnalystAccess(role: string) {
  return role === "analyst" || role === "admin" || role === "owner";
}

/** Who may open a section, in words, for the page shown when a role cannot. */
export function sectionAudience(section: (typeof sections)[number]) {
  if (section.slug === "ai-agent-traces") return "analysts, administrators and owners";
  if (section.group === "Manage") return "administrators and owners";
  return "every member of the organization";
}
