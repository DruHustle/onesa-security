// Real Next.js server smoke test with no external identity or customer credentials.
// Explicitly verifies deployment fails CLOSED. Does not establish production GO.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {setTimeout as sleep} from "node:timers/promises";
import {existsSync} from "node:fs";
import {canOpenSection, hasAnalystAccess, isWorkspaceRole, sections} from "../lib/nav.ts";

assert.ok(existsSync(".next/BUILD_ID"), "Run npm run build before the smoke test");
const management = sections.find(section => section.slug === "administration");
assert.ok(management);
assert.equal(canOpenSection(management, "viewer"), false);
assert.equal(canOpenSection(management, "analyst"), false);
assert.equal(canOpenSection(management, "admin"), true);
assert.equal(canOpenSection(management, "owner"), true);
const traces = sections.find(section => section.slug === "ai-agent-traces");
assert.ok(traces);
assert.equal(canOpenSection(traces, "viewer"), false);
assert.equal(canOpenSection(traces, "analyst"), true);
assert.equal(hasAnalystAccess("viewer"), false);
assert.equal(hasAnalystAccess("analyst"), true);
for (const role of ["viewer", "analyst", "admin", "owner"]) {
  assert.equal(isWorkspaceRole(role), true);
}
for (const role of ["", "unknown", "OWNER", null, undefined, {}, 0]) {
  assert.equal(isWorkspaceRole(role), false);
  for (const section of sections) assert.equal(canOpenSection(section, role), false);
}

const identityKeys = ["AUTH0_DOMAIN","AUTH0_CLIENT_ID","AUTH0_CLIENT_SECRET","AUTH0_SECRET","APP_BASE_URL",
  "OIDC_AUDIENCE","ONESA_API_ORIGIN","ONESA_ORGANIZATION_ID"];

async function withServer(extraEnv, run) {
  const port=String(30000+Math.floor(Math.random()*2000));
  const root="http://127.0.0.1:"+port;
  const env={...process.env, NODE_ENV:"production"};
  for(const key of identityKeys) delete env[key];
  Object.assign(env, extraEnv);
  const child=spawn(process.execPath, ["node_modules/next/dist/bin/next","start","--hostname","127.0.0.1","--port",port], {
    env, stdio:["ignore","pipe","pipe"]
  });
  let output="";
  for (const channel of [child.stdout,child.stderr]) {
    channel.on("data", chunk=>{output=(output+chunk.toString()).slice(-4000);});
  }
  const get = (path, accept="application/json") =>
    fetch(root+path,{redirect:"manual",signal:AbortSignal.timeout(3000),headers:{"Accept":accept}});
  try {
    let ready=false;
    for(let attempt=0;attempt<50;attempt++){
      if(child.exitCode!==null)break;
      try{const r=await get("/api/healthz");if(r.status===200){ready=true;break;}}catch{}
      await sleep(150);
    }
    assert.ok(ready,"Next.js server did not start");
    await run({get, root});
    return output;
  } catch(error) {
    console.error("Server diagnostics (scrub before sharing):", output.slice(-1500));
    throw error;
  } finally {
    child.kill("SIGTERM");
  }
}

async function assertFailsClosed({get, root}) {
  const health=await get("/api/healthz");
  assert.equal(health.status,200);
  const live=await health.json();
  assert.equal(live.status,"alive");
  assert.equal(live.readiness,"unverified");
  const readiness=await get("/api/readyz");
  assert.equal(readiness.status,503,"Missing security dependencies must fail readiness");
  const state=await readiness.json();
  assert.equal(state.status,"not_ready");
  assert.equal(state.identity,"unconfigured");
  assert.equal(readiness.headers.get("cache-control")?.includes("no-store"),true);
  const signIn=await get("/auth/login");
  assert.equal(signIn.status,503,"Unconfigured Auth0 must never create a session");
  assert.equal(signIn.headers.get("set-cookie"), null);
  const browserSignIn=await get("/auth/login", "text/html");
  assert.equal(browserSignIn.status,303,"Browsers return to the explanation page instead of raw JSON");
  assert.equal(new URL(browserSignIn.headers.get("location"),root).search,"?sign-in=unavailable");
  assert.equal(browserSignIn.headers.get("set-cookie"), null);
  const privateApi=await get("/api/security/ai/agent-traces");
  assert.equal(privateApi.status,503,"Protected data API must fail closed");
  const page=await get("/", "text/html");
  assert.equal(page.status,200);
  const html=await page.text();
  assert.match(html, /Sign-in to Onesa Security is not open yet/);
  assert.match(html, /<h1>See what matters. Act with confidence.<\/h1>/);
  assert.match(html, /<h3>Follow every alert to its source<\/h3>/);
  assert.doesNotMatch(html, /href="\/auth\/login/);
  assert.doesNotMatch(html, /https:\/\/account\.onesa\.eu\/register\?product=security/);
  assert.doesNotMatch(html, /<h1>Security command center<\/h1>/);
  const unavailable = (await (await get("/?sign-in=unavailable", "text/html")).text()).replace(/<script[\s\S]*?<\/script>/g, "");
  assert.equal((unavailable.match(/Sign-in to Onesa Security is not open yet/g) || []).length, 1);
  const registrationReturn = await get("/?registration=complete", "text/html");
  assert.equal(registrationReturn.status, 200);
  const registrationReturnHtml = await registrationReturn.text();
  assert.match(registrationReturnHtml, /Your organization must approve Security access/);
  assert.doesNotMatch(registrationReturnHtml, /<h1>Security command center<\/h1>/);
  for (const deepLink of ["/ai-agent-traces", "/administration", "/vulnerabilities"]) {
    const restricted=await get(deepLink, "text/html");
    assert.ok([302,303,307,308].includes(restricted.status), deepLink);
    const target=new URL(restricted.headers.get("location"),root);
    assert.equal(target.pathname + target.search,"/?sign-in=unavailable", deepLink);
  }
  const renewal = await get("/session/renew?returnTo=%2Fvulnerabilities", "text/html");
  assert.equal(renewal.status, 303, "Silent renewal must not start without identity");
  assert.equal(new URL(renewal.headers.get("location"), root).search, "?sign-in=unavailable");
  assert.equal(renewal.headers.get("set-cookie"), null);
  for (const [to, expected] of [["%2Fvulnerabilities", "/vulnerabilities"], ["%2F%2Fevil.example", "/"], ["https%3A%2F%2Fevil.example", "/"]]) {
    const resume = await get("/session/resume?to=" + to, "text/html");
    assert.equal(resume.status, 303);
    assert.equal(resume.headers.get("location"), expected, "Renewal landing only continues to same-site paths");
  }
  const missing = await get("/no-such-page", "text/html");
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /Page not found/);
  assert.equal(page.headers.get("x-frame-options"),"DENY");
  assert.match(page.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
}

try {
  await withServer({}, assertFailsClosed);
  // A malformed identity value (an IPv4 literal is refused by the Auth0 SDK) must
  // fail closed exactly like a missing one, never crash every page with HTTP 500.
  const misconfigured = await withServer({
    AUTH0_DOMAIN: "127.0.0.1", AUTH0_CLIENT_ID: "smoke-client", AUTH0_CLIENT_SECRET: "smoke-not-a-secret",
    AUTH0_SECRET: "0".repeat(64), APP_BASE_URL: "http://127.0.0.1",
  }, assertFailsClosed);
  assert.match(misconfigured, /sign-in is misconfigured/);
  assert.doesNotMatch(misconfigured, /smoke-not-a-secret|smoke-client/);
  console.log("Runtime checks PASS (unconfigured and misconfigured identity): health, fail-closed readiness, no sign-in, browser sign-in explanation, denied data API, safe landing, deep links, no silent renewal, 404, headers");
} catch (error) {
  console.error("Next.js runtime smoke failed:", error?.message ?? error);
  process.exitCode = 1;
}
