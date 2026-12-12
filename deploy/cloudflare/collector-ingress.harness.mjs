// Test harness: runs the real Worker against simulated edge requests.
// Reads {"key": <base64 PKCS#8 Ed25519>, "host": <collector host>} on stdin and
// prints the forwarded assertion plus the status of each refused case.
// Used by services/api/tests/test_collector_ingress.py; contains no secrets.
import worker, { ASSERTION_HEADER } from "./collector-ingress.js";

const input = JSON.parse(await new Promise((resolve) => {
  let data = "";
  process.stdin.on("data", (chunk) => (data += chunk));
  process.stdin.on("end", () => resolve(data));
}));
const env = { COLLECTOR_HOST: input.host, INGRESS_SIGNING_KEY: input.key };
const valid = {
  certPresented: "1", certVerified: "SUCCESS", certRevoked: "0",
  certSubjectDNRFC2253: "CN=onesa-security-collector:test", certFingerprintSHA256: "AB".repeat(32), certSerial: "01",
};

let forwarded;
globalThis.fetch = async (request) => {
  forwarded = request;
  return new Response("{}", { status: 200 });
};

function edgeRequest(path, { method = "POST", host = input.host, tls = valid } = {}) {
  const request = new Request(`https://${host}${path}`, {
    method,
    headers: { "content-type": "application/json", [ASSERTION_HEADER]: "v1.forged.forged" },
    body: method === "POST" ? "{}" : undefined,
  });
  Object.defineProperty(request, "cf", { value: { tlsClientAuth: tls } });
  return request;
}

const cases = {
  "no-cert": edgeRequest("/v1/collector/events", { tls: { certPresented: "0", certVerified: "NONE", certRevoked: "0" } }),
  revoked: edgeRequest("/v1/collector/events", { tls: { ...valid, certRevoked: "1" } }),
  invalid: edgeRequest("/v1/collector/events", { tls: { ...valid, certVerified: "FAILED:self signed certificate" } }),
  "wrong-path": edgeRequest("/v1/alerts"),
  get: edgeRequest("/v1/collector/events", { method: "GET" }),
  query: edgeRequest("/v1/collector/events?x=1"),
  "other-host": edgeRequest("/v1/collector/events", { host: "security-api.example.test" }),
};
const refused = {};
for (const [name, request] of Object.entries(cases)) {
  forwarded = undefined;
  const response = await worker.fetch(request, env);
  refused[name] = forwarded ? "FORWARDED" : response.status;
}

forwarded = undefined;
const ok = await worker.fetch(edgeRequest("/v1/collector/events"), env);
const values = forwarded ? [...forwarded.headers].filter(([k]) => k === ASSERTION_HEADER).map(([, v]) => v) : [];
console.log(JSON.stringify({
  status: ok.status,
  refused,
  assertion: values.join(", "),
  forwarded_header_count: values.length,
}));
