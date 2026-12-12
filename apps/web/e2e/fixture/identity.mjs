// E2E FIXTURE ONLY: a throwaway OpenID provider standing in for Onesa Identity on
// loopback, so the real web BFF and API can be exercised end to end. Never deployed.
// It signs with a key made at start-up and offers a page with one button per fixture person.
import {createHash, createSign, generateKeyPairSync, randomUUID} from "node:crypto";
import {readFileSync} from "node:fs";
import http from "node:http";
import https from "node:https";
import {AUDIENCE, IDP_PAGES, IDP_PAGES_PORT, IDP_PORT, ISSUER, people} from "./config.mjs";

const BASE = `https://127.0.0.1:${IDP_PORT}/`;
const PAGES = IDP_PAGES + "/";
const MFA = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
const CLAIMS = "https://onesa.eu/claims/";
const TTL = 600;
const {privateKey, publicKey} = generateKeyPairSync("rsa", {modulusLength: 2048});
const kid = "e2e-" + randomUUID().slice(0, 8);
const jwk = {...publicKey.export({format: "jwk"}), kid, alg: "RS256", use: "sig"};
const codes = new Map();
const refreshTokens = new Map();

const b64 = value => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
function sign(payload) {
  const unsigned = b64({alg: "RS256", typ: "JWT", kid}) + "." + b64(payload);
  return unsigned + "." + createSign("RSA-SHA256").update(unsigned).sign(privateKey).toString("base64url");
}

function tokens({user, nonce, audience, clientId, mfaTime, sid = randomUUID()}) {
  // Like Auth0, every sign-in is a provider session with its own sid, kept across refreshes.
  const now = Math.floor(Date.now() / 1000);
  const person = people[user];
  const access = {iss: ISSUER, sub: person.sub, aud: [audience], iat: now, exp: now + TTL, scope: "openid profile email offline_access", azp: clientId};
  if (!person.noGrant) {
    access[CLAIMS + "products"] = ["security"];
    access[CLAIMS + "user_id"] = person.sub;
  }
  if (mfaTime) access[CLAIMS + "mfa_time"] = mfaTime;
  const id = {iss: ISSUER, sub: person.sub, aud: clientId, iat: now, exp: now + TTL, sid, name: person.name, email: `${user}@people.e2e.test`, email_verified: true};
  if (nonce) id.nonce = nonce;
  const refresh = randomUUID();
  refreshTokens.set(refresh, {user, audience, clientId, mfaTime, sid});
  return {access_token: sign(access), id_token: sign(id), refresh_token: refresh, token_type: "Bearer", expires_in: TTL, scope: access.scope};
}

const readBody = req => new Promise(resolve => { let data = ""; req.on("data", chunk => data += chunk); req.on("end", () => resolve(data)); });
function json(res, status, data) {
  res.writeHead(status, {"content-type": "application/json", "cache-control": "no-store"});
  res.end(JSON.stringify(data));
}
const escape = value => String(value).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
function signedInPerson(req) {
  const match = /(?:^|;\s*)e2e_idp=([^;]+)/.exec(req.headers.cookie || "");
  if (!match) return null;
  const [user, mfa] = decodeURIComponent(match[1]).split(":");
  return people[user] ? {user, mfaTime: mfa ? Number(mfa) : undefined} : null;
}

async function handler(req, res) {
  const url = new URL(req.url, BASE);
  if (url.pathname === "/.well-known/openid-configuration") return json(res, 200, {
    issuer: ISSUER, authorization_endpoint: PAGES + "authorize", token_endpoint: BASE + "oauth/token",
    jwks_uri: BASE + ".well-known/jwks.json", end_session_endpoint: PAGES + "oidc/logout",
    response_types_supported: ["code"], id_token_signing_alg_values_supported: ["RS256"],
    code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
  });
  if (url.pathname === "/.well-known/jwks.json") return json(res, 200, {keys: [jwk]});
  // Seeding only: a token for a fixture person, from loopback.
  if (url.pathname === "/e2e/token" && people[url.searchParams.get("user")]) {
    const mfaTime = url.searchParams.get("mfa") ? Math.floor(Date.now() / 1000) : undefined;
    return json(res, 200, {access_token: tokens({user: url.searchParams.get("user"), audience: AUDIENCE, clientId: "e2e-client", mfaTime}).access_token});
  }
  if (url.pathname === "/authorize" && req.method === "GET") {
    const params = Object.fromEntries(url.searchParams);
    const wantsMfa = (params.acr_values || "").split(" ").includes(MFA);
    if (params.prompt === "none") {
      const back = new URL(params.redirect_uri);
      back.searchParams.set("state", params.state);
      const known = signedInPerson(req);
      if (known && !wantsMfa) {
        const code = randomUUID();
        codes.set(code, {user: known.user, nonce: params.nonce, audience: params.audience, clientId: params.client_id, challenge: params.code_challenge, mfaTime: known.mfaTime});
        back.searchParams.set("code", code);
      } else back.searchParams.set("error", "login_required");
      res.writeHead(302, {location: back.href});
      return res.end();
    }
    res.writeHead(200, {"content-type": "text/html; charset=utf-8"});
    return res.end(`<!doctype html><html lang="en"><title>Fixture sign-in</title><main><h1>Fixture sign-in</h1>
      <p>${wantsMfa ? "Multi-factor check requested" : "Plain sign-in"}</p>
      <form method="post" action="/authorize"><input type="hidden" name="p" value="${escape(JSON.stringify(params))}">
      <label><input type="checkbox" name="mfa" value="1" ${wantsMfa ? "checked" : ""}> Complete a multi-factor check</label>
      <label><input type="checkbox" name="stale" value="1"> The last multi-factor check was 10 minutes ago</label>
      ${Object.keys(people).map(user => `<button name="user" value="${user}">${user}</button>`).join(" ")}
      <button name="user" value="__deny">Deny</button></form></main></html>`);
  }
  if (url.pathname === "/authorize" && req.method === "POST") {
    const form = new URLSearchParams(await readBody(req));
    const params = JSON.parse(form.get("p"));
    const back = new URL(params.redirect_uri);
    back.searchParams.set("state", params.state);
    const user = form.get("user");
    if (!people[user]) {
      back.searchParams.set("error", "access_denied");
    } else {
      const code = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      const mfaTime = form.get("stale") ? now - 600 : form.get("mfa") ? now : undefined;
      codes.set(code, {user, nonce: params.nonce, audience: params.audience, clientId: params.client_id, challenge: params.code_challenge, mfaTime});
      back.searchParams.set("code", code);
      res.setHeader("set-cookie", `e2e_idp=${encodeURIComponent(user + ":" + (mfaTime ?? ""))}; Path=/; HttpOnly; SameSite=Lax`);
    }
    res.writeHead(302, {location: back.href});
    return res.end();
  }
  if (url.pathname === "/oauth/token" && req.method === "POST") {
    const form = new URLSearchParams(await readBody(req));
    if (form.get("grant_type") === "authorization_code") {
      const entry = codes.get(form.get("code"));
      codes.delete(form.get("code"));
      const verifier = form.get("code_verifier") || "";
      if (!entry || (entry.challenge && createHash("sha256").update(verifier).digest("base64url") !== entry.challenge)) return json(res, 400, {error: "invalid_grant"});
      return json(res, 200, tokens(entry));
    }
    if (form.get("grant_type") === "refresh_token") {
      const entry = refreshTokens.get(form.get("refresh_token"));
      if (!entry) return json(res, 400, {error: "invalid_grant"});
      const {id_token: _, ...rest} = tokens(entry);
      return json(res, 200, rest);
    }
    return json(res, 400, {error: "unsupported_grant_type"});
  }
  if (url.pathname === "/oidc/logout") {
    res.writeHead(302, {location: url.searchParams.get("post_logout_redirect_uri") || "about:blank", "set-cookie": "e2e_idp=; Path=/; Max-Age=0"});
    return res.end();
  }
  json(res, 404, {error: "not_found"});
}

const tls = {key: readFileSync(process.env.E2E_TLS_KEY), cert: readFileSync(process.env.E2E_TLS_CERT)};
https.createServer(tls, handler).listen(IDP_PORT, "127.0.0.1");
http.createServer(handler).listen(IDP_PAGES_PORT, "127.0.0.1");
