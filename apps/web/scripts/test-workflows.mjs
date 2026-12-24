import assert from "node:assert/strict";
import {registerHooks} from "node:module";
import test from "node:test";

// App modules import siblings without an extension (bundler resolution); Node's own
// loader needs one, so resolve "./x" to "./x.ts" for this test run only.
registerHooks({
  resolve(specifier, context, next) {
    if (/^\.{1,2}\/[^.]*$/.test(specifier) && context.parentURL?.includes("/lib/")) return next(specifier + ".ts", context);
    return next(specifier, context);
  },
});

const {formatWhen, timeAgo, eventTypeLabel, severityRank, auditActionLabel, guardrailOutcome, actorLabel, agentStepLabel} = await import("../lib/format.ts");
const {attentionItems} = await import("../lib/attention.ts");
const {isEvidenceRef, decisionDraftKey, EVIDENCE_PATTERN} = await import("../lib/validation.ts");
const {describeApiFailure, requestAccessHref, notConfigured} = await import("../lib/api-errors.ts");
const {sections, sectionAudience, canOpenSection} = await import("../lib/nav.ts");

const now = new Date("2026-12-10T14:00:00Z");

test("relative times help triage and never invent a future", () => {
  assert.equal(timeAgo("2026-12-10T13:59:30Z", now), "just now");
  assert.equal(timeAgo("2026-12-10T13:48:00Z", now), "12 min ago");
  assert.equal(timeAgo("2026-12-10T11:00:00", now), "3 h ago", "offset-less values are UTC");
  assert.equal(timeAgo("2026-12-07T14:00:00Z", now), "3 days ago");
  assert.equal(timeAgo("2026-10-01T14:00:00Z", now), "");
  assert.equal(timeAgo("2026-12-10T15:00:00Z", now), "");
  assert.equal(timeAgo("not a time", now), "");
  assert.equal(formatWhen("2026-12-10T13:48:00Z", now), "10 Dec 2026, 13:48 UTC · 12 min ago");
  assert.equal(formatWhen("2026-10-01T14:00:00Z", now), "1 Oct 2026, 14:00 UTC");
});

test("event types, audit actions and severities read as plain language", () => {
  assert.equal(eventTypeLabel("auth.failure"), "Failed sign-in");
  assert.equal(eventTypeLabel("custom.vendor_event"), "custom.vendor_event");
  assert.deepEqual(["low", "critical", "unknown", "high", "medium"].sort((a, b) => severityRank(a) - severityRank(b)),
    ["critical", "high", "medium", "low", "unknown"]);
  assert.equal(auditActionLabel("remediation.approved"), "Approved a fix plan");
  assert.equal(auditActionLabel("alert.new_action"), "alert · new action");
});

test("AI check outcomes explain the reason instead of showing a code", () => {
  assert.deepEqual(guardrailOutcome("Block", "INJECTION_PATTERN").heading, "Blocked");
  assert.match(guardrailOutcome("Block", "INJECTION_PATTERN").explanation, /prompt injection/);
  assert.equal(guardrailOutcome("Redact", "EMAIL_REDACTED").heading, "Allowed with details masked");
  assert.match(guardrailOutcome("Allow", "BASELINE_ACCEPTED").explanation, /not a guarantee/);
  assert.equal(guardrailOutcome("Allow", "SOMETHING_NEW").explanation, "The guardrail policy decided this outcome.");
});

test("the overview lists only real work, most severe first", () => {
  const alerts = [{status: "open", severity: "high"}, {status: "investigating", severity: "low"}, {status: "closed", severity: "critical"}];
  const findings = [{status: "reported", severity: "critical"}, {status: "verified_false_positive", severity: "high"}];
  const items = attentionItems({alerts, findings, proposals: [], role: "analyst", me: "u1"});
  assert.deepEqual(items.map(i => [i.key, i.tone, i.title, i.href]), [
    ["alerts", "high", "2 alerts need action", "/security-operations"],
    ["findings", "critical", "1 weakness to review", "/vulnerabilities"],
  ]);
  assert.equal(items[0].detail, "1 not started · 1 under investigation · 1 high · 1 low");
  const lone = attentionItems({alerts: [{status: "open", severity: "medium"}], findings: [], proposals: [], role: "owner", me: "u1"});
  assert.equal(lone[0].detail, "1 not started · 1 medium", "one alert never reads like two");
  const odd = attentionItems({alerts: [{status: "open", severity: "informational"}, {status: "open", severity: "critical"}], findings: [], proposals: [], role: "owner", me: "u1"});
  assert.equal(odd[0].detail, "2 not started · 1 critical · 1 unrated");
  assert.deepEqual(attentionItems({alerts: [], findings: [], proposals: [], role: "owner", me: "u1"}), []);
});

test("fix plans ask the right owner to decide", () => {
  const proposals = [{status: "pending", requested_by: "u1"}, {status: "pending", requested_by: "u2"}, {status: "approved", requested_by: "u2"}];
  const owner = attentionItems({alerts: [], findings: [], proposals, role: "owner", me: "u1"});
  assert.deepEqual(owner.map(i => [i.key, i.title]), [
    ["decide", "1 fix plan waits for your decision"],
    ["mine", "1 plan you proposed waits for another owner"],
  ]);
  const analyst = attentionItems({alerts: [], findings: [], proposals, role: "analyst", me: "u3"});
  assert.deepEqual(analyst.map(i => [i.key, i.title]), [["pending", "2 fix plans wait for an owner"]]);
});

test("evidence references mirror the API constraint and drafts are per proposal", () => {
  for (const ok of ["ticket-4411", "posture-scan:0001", "CHG.2026_12"]) assert.ok(isEvidenceRef(ok), ok);
  for (const bad of ["short", "has space-in-it", "a/b/c/d/e/f", "x".repeat(121), "<script>alert"]) assert.ok(!isEvidenceRef(bad), bad);
  assert.doesNotThrow(() => new RegExp(EVIDENCE_PATTERN, "v"));
  assert.notEqual(decisionDraftKey("p1"), decisionDraftKey("p2"));
});

test("refusals have a heading and a next step", () => {
  const grant = describeApiFailure(403, "An active Onesa Security product grant is required", null);
  assert.equal(grant.title, "Onesa Security access needed");
  assert.equal(grant.requestAccess, true);
  assert.equal(new URL(requestAccessHref).host, "account.onesa.eu");
  assert.equal(describeApiFailure(403, "anything", "mfa").title, "Verify it’s you");
  assert.equal(describeApiFailure(403, "Organization access denied", null).requestAccess, undefined);
  assert.equal(describeApiFailure(403, "upstream says <b>hi</b>", null).error, "Your organization role does not allow this action.");
  assert.equal(describeApiFailure(502, null, null).title, "Onesa Security is unavailable");
  assert.equal(notConfigured.title, "Workspace not connected yet");
});

test("role refusals name exactly who can open a section", () => {
  const audiences = {viewer: "every member", analyst: "analysts", admin: "administrators", owner: "owners"};
  for (const section of sections) {
    const audience = sectionAudience(section);
    for (const [role, word] of Object.entries(audiences)) {
      // The words shown to a refused member must agree with the real access rule.
      if (canOpenSection(section, role)) assert.ok(audience.includes(word) || audience.startsWith("every"), `${section.slug} ${role}`);
    }
  }
  assert.equal(sectionAudience(sections.find(s => s.slug === "ai-agent-traces")), "analysts, administrators and owners");
  assert.equal(sectionAudience(sections.find(s => s.slug === "administration")), "administrators and owners");
});

const {matches, searchQuery} = await import("../lib/search.ts");
const {toCsv} = await import("../lib/csv.ts");

test("search finds rows by every word, ignoring case and accents", () => {
  assert.equal(searchQuery(["  Remote   desktop  ", "x"]), "Remote desktop");
  assert.equal(searchQuery(undefined), "");
  assert.equal(searchQuery("x".repeat(150)).length, 100);
  assert.ok(matches("", ["anything"]));
  assert.ok(matches("remote finance", ["Remote desktop exposed", "laptop:finance-07"]));
  assert.ok(matches("zurich", ["Zürich office"]));
  assert.ok(!matches("remote linux", ["Remote desktop exposed", "windows"]));
  assert.ok(matches("cve-2024", [null, "CVE-2024-1234"]));
});

test("CSV export escapes text and neutralises spreadsheet formulas", () => {
  const csv = toCsv([{a: "=HYPERLINK(\"x\")", b: 'Say "hi", then\nleave', c: null}, {a: "-1", b: "@sum", c: 3}],
    [{header: "A", value: r => r.a}, {header: "B", value: r => r.b}, {header: "C", value: r => r.c}]);
  assert.ok(csv.startsWith("﻿A,B,C\r\n"));
  const [, first, second] = csv.slice(1).split("\r\n");
  assert.equal(first, `"'=HYPERLINK(""x"")","Say ""hi"", then\nleave",`);
  assert.equal(second, "'-1,'@sum,3");
});

test("collectors and agent steps are named in plain words, and unknown values stay as they are", () => {
  assert.equal(actorLabel("collector:dae467d2-27e1-4c55-9b0f-0123456789ab"), "Collector dae467d2");
  assert.equal(actorLabel("collector:not-an-id"), "collector:not-an-id");
  assert.equal(actorLabel("auth0|abc"), "auth0|abc");
  assert.equal(agentStepLabel("tool_review"), "Tool review");
  assert.equal(agentStepLabel("denied"), "Denied");
  assert.equal(agentStepLabel("something_new"), "something_new");
});
