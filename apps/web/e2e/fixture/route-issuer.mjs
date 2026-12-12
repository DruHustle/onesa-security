// E2E FIXTURE ONLY, loaded with `node --import` into the web process: the Auth0 SDK
// talks to the fixture issuer name, which this routes to the loopback provider.
import {ISSUER, IDP_PORT} from "./config.mjs";

const original = globalThis.fetch;
const to = `https://127.0.0.1:${IDP_PORT}/`;
globalThis.fetch = function (input, init) {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url;
  if (typeof href === "string" && href.startsWith(ISSUER)) {
    const next = to + href.slice(ISSUER.length);
    input = typeof input === "string" || input instanceof URL ? next : new Request(next, input);
  }
  return original.call(this, input, init);
};
