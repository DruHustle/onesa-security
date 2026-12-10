// E2E FIXTURE ONLY. Loopback ports and fixed identifiers shared by the fixture and the specs.
export const WEB_PORT = Number(process.env.E2E_WEB_PORT || 3471);
export const API_PORT = WEB_PORT + 1;
export const IDP_PORT = WEB_PORT + 2; // HTTPS: discovery, token endpoint and signing keys
export const IDP_PAGES_PORT = WEB_PORT + 3; // HTTP: the sign-in and sign-out pages the browser opens
export const WEB = `http://127.0.0.1:${WEB_PORT}`;
export const IDP_PAGES = `http://127.0.0.1:${IDP_PAGES_PORT}`;
// A reserved .test name: never resolved, the fixture routes it to the loopback provider.
export const ISSUER = "https://identity.e2e.test/";
export const AUDIENCE = "https://security-api.onesa.eu";
export const ORG = "11111111-2222-4333-8444-555555555555";
export const OTHER_ORG = "99999999-2222-4333-8444-555555555555";

// Fixture people. The API gives them these memberships; "nogrant" has no Security product grant.
export const people = {
  owner1: {sub: "auth0|e2e-owner-1", name: "Olivia Owner", role: "owner"},
  owner2: {sub: "auth0|e2e-owner-2", name: "Omar Owner", role: "owner"},
  admin: {sub: "auth0|e2e-admin", name: "Ada Admin", role: "admin"},
  analyst: {sub: "auth0|e2e-analyst", name: "Ana Analyst", role: "analyst"},
  viewer: {sub: "auth0|e2e-viewer", name: "Victor Viewer", role: "viewer"},
  outsider: {sub: "auth0|e2e-outsider", name: "Otto Outsider", role: null},
  nogrant: {sub: "auth0|e2e-nogrant", name: "Nina No-Grant", role: null, noGrant: true},
};
