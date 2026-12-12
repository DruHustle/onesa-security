// Onesa Security collector ingress (Cloudflare Worker, route COLLECTOR_HOST/*).
//
// The edge verifies the collector's client certificate against the account's
// Cloudflare-managed CA (mTLS is enabled for COLLECTOR_HOST). This Worker
// refuses anything missing, invalid or revoked, allows only collector writes,
// and signs what it verified with an Ed25519 key that exists only here. The
// API checks that signature (services/api/app/ingress.py), so no header a
// caller types can stand in for certificate verification.
//
// Bindings: COLLECTOR_HOST (plain text), INGRESS_SIGNING_KEY (secret: base64
// PKCS#8 Ed25519 private key). Never log certificate details or requests.

export const ASSERTION_HEADER = "onesa-collector-assertion";
const COLLECTOR_PATH = /^\/v1\/collector\/(?:assets|events|findings|ai\/agent-traces)$/;

const encoder = new TextEncoder();

function b64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function refuse(status, detail) {
  return new Response(JSON.stringify({ detail }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

let cachedKey;
async function signingKey(env) {
  if (!cachedKey) {
    const der = Uint8Array.from(atob(env.INGRESS_SIGNING_KEY), (c) => c.charCodeAt(0));
    cachedKey = crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
  }
  return cachedKey;
}

export async function signAssertion(env, claims) {
  const payload = b64url(encoder.encode(JSON.stringify(claims)));
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, await signingKey(env), encoder.encode("v1." + payload));
  return `v1.${payload}.${b64url(signature)}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!env.COLLECTOR_HOST || !env.INGRESS_SIGNING_KEY || url.hostname !== env.COLLECTOR_HOST) {
      return refuse(404, "Not found");
    }
    if (request.method !== "POST" || !COLLECTOR_PATH.test(url.pathname) || url.search) {
      return refuse(404, "Not found");
    }
    const tls = (request.cf && request.cf.tlsClientAuth) || {};
    if (tls.certPresented !== "1" || tls.certVerified !== "SUCCESS" || tls.certRevoked !== "0") {
      return refuse(403, "A valid, unrevoked Onesa collector client certificate is required");
    }
    const subject = tls.certSubjectDNRFC2253 || "";
    const fp = String(tls.certFingerprintSHA256 || "").toLowerCase();
    if (!subject || subject.length > 512 || !/^[0-9a-f]{64}$/.test(fp)) {
      return refuse(403, "A valid, unrevoked Onesa collector client certificate is required");
    }
    const assertion = await signAssertion(env, {
      v: 1,
      iat: Math.floor(Date.now() / 1000),
      host: url.hostname,
      method: request.method,
      path: url.pathname,
      subject,
      fp,
      serial: String(tls.certSerial || ""),
    });
    const headers = new Headers(request.headers);
    headers.delete(ASSERTION_HEADER);
    headers.set(ASSERTION_HEADER, assertion);
    // A route Worker's fetch to its own hostname goes to the origin (the tunnel).
    return fetch(new Request(request, { headers }));
  },
};
