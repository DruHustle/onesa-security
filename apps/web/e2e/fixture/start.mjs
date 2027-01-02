// E2E FIXTURE ONLY. Starts on loopback: the fixture identity provider, the real Security API
// on a temporary SQLite database, and this app's production build (`npm run build` first).
// Records are reported through the API's collector endpoints, as a real collector would.
// What the specs prove holds for this fixture only: it is not staging or production qualification.
import {execFileSync, spawn} from "node:child_process";
import {randomBytes} from "node:crypto";
import {mkdtempSync, readFileSync, rmSync} from "node:fs";
import https from "node:https";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {API_PORT, AUDIENCE, IDP_PORT, ISSUER, ORG, OTHER_ORG, WEB, WEB_PORT, people} from "./config.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const web = join(here, "../..");
const api = join(web, "../../services/api");
const dir = mkdtempSync(join(tmpdir(), "onesa-security-e2e-"));
const key = join(dir, "key.pem"), cert = join(dir, "cert.pem");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1",
  "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], {stdio: "ignore"});
const ca = readFileSync(cert);

const children = [];
let stopping = false;
function stop(code) {
  stopping = true;
  for (const child of children) child.kill("SIGTERM");
  rmSync(dir, {recursive: true, force: true});
  process.exit(code);
}
process.on("SIGTERM", () => stop(0));
process.on("SIGINT", () => stop(0));
function run(command, args, options) {
  const child = spawn(command, args, {stdio: ["ignore", "inherit", "inherit"], ...options});
  children.push(child);
  child.on("exit", code => { if (!stopping) { console.error(`e2e fixture: ${command} exited with ${code}`); stop(1); } });
}

function call(method, url, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request(url, {method, ca, headers: {"content-type": "application/json", ...headers}}, res => {
      let text = "";
      res.on("data", chunk => text += chunk);
      res.on("end", () => { let data = null; try { data = JSON.parse(text); } catch { data = text; } resolve({status: res.statusCode, data}); });
    });
    request.on("error", reject);
    if (body !== undefined) request.write(JSON.stringify(body));
    request.end();
  });
}
async function expectCall(expected, ...args) {
  const result = await call(...args);
  if (!expected.includes(result.status)) throw new Error(`e2e seed: ${args[0]} ${args[1]} returned ${result.status} ${JSON.stringify(result.data)}`);
  return result.data;
}
async function waitFor(url) {
  for (let i = 0; i < 120; i++) {
    try { if ((await call("GET", url)).status === 200) return; } catch { /* not up yet */ }
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  throw new Error("e2e fixture: timed out waiting for " + url);
}

const tlsEnv = {E2E_TLS_KEY: key, E2E_TLS_CERT: cert};
run(process.execPath, [join(here, "identity.mjs")], {env: {...process.env, ...tlsEnv}});
const members = Object.values(people).filter(p => p.role).map(p => `${p.sub}=${p.role}`).join(",");
run(process.env.E2E_PYTHON || "python3", [join(here, "api.py"), String(API_PORT), key, cert], {cwd: api, env: {
  ...process.env, SSL_CERT_FILE: cert, DATABASE_URL: `sqlite:///${join(dir, "e2e.db")}`, OIDC_ISSUER: ISSUER, OIDC_AUDIENCE: AUDIENCE,
  E2E_IDP_ORIGIN: `https://127.0.0.1:${IDP_PORT}/`, E2E_ORG: ORG, E2E_OTHER_ORG: OTHER_ORG, E2E_MEMBERS: members, E2E_OUTSIDER: people.outsider.sub,
}});
const API = `https://127.0.0.1:${API_PORT}`;
await waitFor(`https://127.0.0.1:${IDP_PORT}/.well-known/jwks.json`);
await waitFor(API + "/readyz");

// Seed through the API, the way a collector reports: assets, events (which raise alerts), weaknesses, agent steps.
const {access_token: token} = await expectCall([200], "GET", `https://127.0.0.1:${IDP_PORT}/e2e/token?user=owner1&mfa=1`);
const collector = await expectCall([200, 201], "POST", API + "/v1/collectors", {name: "e2e-linux-collector"}, {authorization: "Bearer " + token, "x-onesa-organization": ORG});
const as = {authorization: "Collector " + collector.credential};
for (const [ref, category, label, os] of [["host:web-01", "server", "web-01", "linux"], ["host:db-01", "server", "db-01", "linux"], ["laptop:finance-07", "endpoint", "finance-07", "windows"]]) {
  await expectCall([200, 201], "POST", API + "/v1/collector/assets", {external_ref: ref, category, label, os_family: os}, as);
}
const now = Date.now();
const at = minutesAgo => new Date(now - minutesAgo * 60_000).toISOString();
const events = [
  ...Array.from({length: 6}, (_, i) => ({external_id: `evt-auth-fail-${i}`, event_type: "auth.failure", subject_ref: "user:alice", asset_ref: ["host:web-01", "host:db-01", null][i % 3], occurred_at: at(20 - i)})),
  {external_id: "evt-priv-1", event_type: "iam.privilege_change", subject_ref: "user:bob", asset_ref: "host:db-01", occurred_at: at(12)},
  {external_id: "evt-persist-1", event_type: "endpoint.persistence", subject_ref: "process:updater.exe", asset_ref: "laptop:finance-07", occurred_at: at(90)},
  {external_id: "evt-auth-ok-1", event_type: "auth.success", subject_ref: "user:carol", asset_ref: "laptop:finance-07", occurred_at: at(60)},
];
for (const event of events) await expectCall([200, 201, 202], "POST", API + "/v1/collector/events", event, as);
const findings = [
  ["finding-crit", "laptop:finance-07", "Remote desktop exposed without network level authentication", "exposure", "critical", null],
  ["finding-high", "host:web-01", "Outdated OpenSSL package", "software", "high", "CVE-2024-12345"],
  ["finding-med", "host:web-01", "OpenSSH allows password authentication", "configuration", "medium", null],
  ["finding-low", "laptop:finance-07", "Screen lock timeout longer than policy", "configuration", "low", null],
];
for (const [id, asset, title, category, severity, cve] of findings) {
  await expectCall([200, 201, 202], "POST", API + "/v1/collector/findings", {external_id: id, asset_ref: asset, title, category, severity, cve_id: cve, evidence_ref: "posture-scan-" + id}, as);
}
const trace = crypto.randomUUID(), root = crypto.randomUUID();
await expectCall([200, 201, 202], "POST", API + "/v1/collector/ai/agent-traces", {trace_id: trace, span_id: root, agent_ref: "support-agent", phase: "planning", outcome: "success", elapsed_us: 1530, occurred_at: at(5)}, as);
await expectCall([200, 201, 202], "POST", API + "/v1/collector/ai/agent-traces", {trace_id: trace, span_id: crypto.randomUUID(), parent_span_id: root, agent_ref: "support-agent", phase: "tool_review", outcome: "denied", elapsed_us: 220, occurred_at: at(5)}, as);

run(process.execPath, ["--import", join(here, "route-issuer.mjs"), join(web, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(WEB_PORT)], {cwd: web, env: {
  ...process.env, NODE_EXTRA_CA_CERTS: cert, AUTH0_DOMAIN: new URL(ISSUER).host, AUTH0_CLIENT_ID: "e2e-client",
  // Throwaway per-run values for the fixture provider; never real secrets.
  AUTH0_CLIENT_SECRET: randomBytes(24).toString("hex"), AUTH0_SECRET: randomBytes(32).toString("hex"),
  APP_BASE_URL: WEB, OIDC_AUDIENCE: AUDIENCE, ONESA_API_ORIGIN: API, ONESA_ORGANIZATION_ID: ORG,
}});
