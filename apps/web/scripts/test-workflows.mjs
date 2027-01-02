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

const {formatWhen, timeAgo, timeSpan, eventTypeLabel, severityRank, auditActionLabel, guardrailOutcome, actorLabel, agentStepLabel} = await import("../lib/format.ts");
const {attentionItems, nothingOpen} = await import("../lib/attention.ts");
const {alertSystems, alertSystemsCell, collectorOrder, countSystems, systemNamer} = await import("../lib/systems.ts");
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

const calm = {checked_at: "2026-12-10T14:00:00Z", systems: 2, systems_reporting: 2, quiet_systems: {count: 0, latest: []}, collectors: null};
const silent = (reporting, role = "owner") => attentionItems({alerts: [], findings: [], proposals: [], reporting: {...calm, ...reporting}, role, me: "u1"});
const none = {count: 0, latest: []};

test("a system that went quiet is named, and many stay one calm line", () => {
  const system = (asset_label, last_seen) => ({asset_ref: "linux-" + asset_label, asset_label, last_seen});
  const one = silent({quiet_systems: {count: 1, latest: [system("web-1", "2026-12-07T09:12:00Z")]}});
  assert.deepEqual(one.map(i => [i.key, i.title, i.href, i.tone]), [["quiet", "web-1 has not reported for 3 days", "/assets-endpoints", "high"]]);
  assert.match(one[0].detail, /^Last report 7 Dec 2026, 09:12 UTC\. /);
  // The length of the silence does not depend on the time zone a value is written in.
  const offset = silent({quiet_systems: {count: 1, latest: [system("web-1", "2026-12-09T14:30:00+02:00")]}});
  assert.equal(offset[0].title, "web-1 has not reported for 25 hours");
  const many = silent({quiet_systems: {count: 4, latest: ["web-1", "web-2", "db-1"].map(n => system(n, "2026-12-07T09:12:00Z"))}});
  assert.deepEqual(many.map(i => i.title), ["4 systems have not reported for more than 24 hours"]);
  assert.match(many[0].detail, /^web-1, web-2, db-1 and 1 more\. /);
});

test("administrators hear about collectors that ended or end within two days", () => {
  const collector = (name, expires_at, last_report = "2026-12-10T13:00:00Z") => ({id: name, name, expires_at, last_report});
  const ends = expires_at => silent({collectors: {ended: none, ending: {count: 1, latest: [collector("Web servers", expires_at)]}}})[0].title;
  assert.equal(ends("2026-12-12T13:00:00Z"), "Collector “Web servers” ends in 2 days");
  assert.equal(ends("2026-12-11T15:30:00Z"), "Collector “Web servers” ends in 25 hours");
  assert.equal(ends("2026-12-10T15:30:00Z"), "Collector “Web servers” ends in 1 hour");
  assert.equal(ends("2026-12-10T14:30:00Z"), "Collector “Web servers” ends in less than an hour");
  const items = silent({collectors: {ended: {count: 1, latest: [collector("Old", "2026-12-09T14:00:00Z", null)]},
    ending: {count: 2, latest: [collector("A", "2026-12-11T14:00:00Z"), collector("B", "2026-12-11T15:00:00Z")]}}});
  assert.deepEqual(items.map(i => [i.key, i.title, i.href]), [
    ["ended", "Collector “Old” has ended", "/integrations"],
    ["ending", "2 collectors end within 2 days", "/integrations"],
  ]);
  assert.match(items[0].detail, /^Ended 9 Dec 2026, 14:00 UTC and never reported a system\. Add a new collector/);
  assert.match(items[1].detail, /^“A” and “B”\. /);
});

test("an empty list never claims that all is well when nothing reports", () => {
  assert.deepEqual(silent({}), []);
  assert.match(nothingOpen(calm), /no watched system has gone quiet/);
  assert.match(nothingOpen({...calm, systems_reporting: 0}), /No system is reporting .* does not mean that all is well/);
  assert.equal(timeSpan("2026-12-10T13:30:00Z", "2026-12-10T14:00:00Z"), "");
  assert.equal(timeSpan("not a time", "2026-12-10T14:00:00Z"), "");
});

test("alerts name every computer, and computers that share a name stay apart", () => {
  const web = n => ({asset_ref: `linux-${n}`, asset_label: `web-${n}`});
  const plain = systemNamer([web(1), web(2), web(3), web(1)]);
  assert.deepEqual(alertSystems({systems: [web(1)], unnamed_events: false}, plain), {label: "System", names: "web-1"});
  assert.deepEqual(alertSystems({systems: [web(1), web(2), web(3)]}, plain), {label: "Across 3 systems", names: "web-1, web-2 and web-3"});
  assert.equal(alertSystems({systems: [web(1), web(2)], systems_limited: true}, plain).label, "Across 2 or more systems");
  assert.equal(alertSystems({systems: [web(1)], unnamed_events: true}, plain).names, "web-1 (some events name no system)");
  assert.equal(alertSystems({systems: [], unnamed_events: true}, plain).names, "not named in these events");
  assert.equal(alertSystems({}, plain), null, "an older API says nothing about systems");
  const copies = [{asset_ref: "linux-a", asset_label: "ubuntu"}, {asset_ref: "linux-b", asset_label: "ubuntu"}];
  assert.equal(alertSystems({systems: copies}, systemNamer(copies)).names, "ubuntu (linux-a) and ubuntu (linux-b)");
  assert.equal(plain({asset_ref: "linux-9", asset_label: null}), "linux-9", "without a name the code is shown");
  assert.equal(plain({asset_ref: null, asset_label: null}), "");
});

test("the alerts CSV names systems as the page does", () => {
  const [web1, web2] = [1, 2].map(n => ({asset_ref: `linux-${n}`, asset_label: `web-${n}`}));
  const [copy1, copy2] = ["a", "b"].map(n => ({asset_ref: `linux-${n}`, asset_label: "ubuntu"}));
  const alerts = [{systems: [web1, web2]}, {systems: [copy1, web1]}, {systems: [copy2]}, {systems: [web1, web2], systems_limited: true},
    {systems: [web1], unnamed_events: true}, {systems: [], unnamed_events: true}, {}];
  assert.deepEqual(alerts.map(alertSystemsCell(alerts)), ["web-1; web-2", "ubuntu (linux-a); web-1", "ubuntu (linux-b)", "web-1; web-2; and possibly more",
    "web-1; some events name no system", "not named in these events", undefined]);
});

test("the collector list mentions its limit only when it is long enough to reach it", () => {
  assert.equal(collectorOrder(4, true), "Those to replace or revoke come first.");
  assert.equal(collectorOrder(199, false), "Newest first.");
  assert.equal(collectorOrder(200, false), "Newest first. Older inactive ones may not be listed.");
  assert.equal(collectorOrder(286, true), "Those to replace or revoke come first. Older inactive ones may not be listed.");
});

test("a computer that was added again every week is counted once", () => {
  const entry = (external_ref, label) => ({external_ref, label});
  assert.equal(countSystems([entry("linux-1", "web-1"), entry("linux-1", "web-1"), entry("linux-1", "web-1")]), 1);
  assert.equal(countSystems([entry("linux-1", "web-1"), entry("linux-1", "copy"), entry("linux-2", "web-1")]), 3);
  assert.equal(countSystems([]), 0);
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
