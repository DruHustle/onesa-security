# Onesa Security — exact configuration and commissioning contract

Status (2026-12-12):
- **Restricted engineering deployment**: the protected web host, the Oracle API and the owner's Onesa UG workspace are commissioned, and a signed owner session works end to end.
- **Customer GO is NOT given.** An off-site backup and the acceptance items below are still open; see `RELEASE_DECISION.md`.

## Existing verified settings

The authoritative Cloudflare zone `onesa.eu` contains DNS-only CNAME `security.onesa.eu` → Vercel's recommended project CNAME. Vercel reports project domain **verified**, HTTPS correctly configured, and Vercel Authentication **all deployments**. Browser requests from unauthenticated clients redirect to Vercel sign-in. Keep that protection until independent product acceptance.

Vercel contains non-secret `AUTH0_DOMAIN`, `OIDC_AUDIENCE` and production `APP_BASE_URL`. Production identity follows the shared-client exception below. Separately generated 32-byte `AUTH0_SECRET` values are stored as **sensitive**, production versus preview. Never print, export or reuse the secret across Onesa products.

## Missing external authorization and actual commissioning

**Auth0 tenant / Onesa Identity:** production uses the shared-client exception below instead of a dedicated Security application and API. The issuer stays `https://auth.onesa.eu/`, and the production callback is **exactly** `https://security.onesa.eu/auth/callback`. Store `AUTH0_CLIENT_ID` as server config and `AUTH0_CLIENT_SECRET` as a **sensitive** value in the Vercel **production** scope only. Never paste either into Git, chat, logs or frontend bundles. Verify actual MFA, token audience, callback, logout and access denial before qualification.

### Shared identity client exception (owner decision, 2026-12-09)

The Auth0 tenant runs on the Free plan, and all 10 application slots and all 10 API slots are in use. Security therefore does not get its own application or the `https://security-api.onesa.eu` API.

**What production uses:**
- **Client:** the confidential "Onesa Intranet" web client, which Portal, Internal Documents and IT Infrastructure already use. Onesa Identity added Security's callback and logout URL `https://security.onesa.eu` to it.
- **No web origin.** None is registered for Security: the server-side SDK doesn't need one, and one would let this site run silent browser sign-ins for the other tools on the client.
- **Audience:** Portal's API, `https://api.portal.onesa.eu`, with Security registered as a member.
- **Product selection:** Onesa Identity selects product `security` only from that exact, Auth0-validated callback, and issues `https://onesa.eu/claims/products: ["security"]`.
- **Configuration:** set `OIDC_AUDIENCE=https://api.portal.onesa.eu` explicitly in Vercel production and on the Security API. Don't rely on the code default (`https://security-api.onesa.eu`), which stays for local development and a possible future dedicated audience.

**Controls that must hold:**
- **The Security API accepts a token only when the product claim is exactly `["security"]`.** Tokens for Portal, and tokens that list several products, are refused with 403. Portal likewise refuses tokens without `portal`. `services/api/tests/test_auth_guardrails.py` pins this rule for the shared audience.
- **Tenant membership is still checked on every request**, and RLS still applies. Signing in grants no tenant role.
- **Preview deployments keep identity unset.** There is no slot for a staging client, so previews fail closed; production is the only place Security can sign in.
- **No refresh tokens.** Portal's API doesn't allow offline access, so access tokens end after a few minutes. A page that finds the token ended renews the session once with `prompt=none` (`/session/renew`), which succeeds without a prompt inside Onesa Identity's 8-hour verification window. The renewal returns through `/session/resume`, so any failed renewal shows "Sign in again" on the same page, and a 2-minute guard cookie prevents a second attempt. This includes `access_denied`: Identity's Action can only deny during `prompt=none`, for example once the 8-hour window has ended. A user who really lacks access is denied again at the interactive sign-in and sees why. Client actions and the live trace feed stop and offer "Sign in again". Admin and owner actions still require the fresh (≤ 5 minutes) MFA step-up.
- **Secret rotation covers every holder.** The client secret has several holders, so a rotation must update Portal, Internal Documents, IT Infrastructure / Cloudflare Access and Security together.

**Exit:** move to a dedicated Security client and audience when a slot frees up or the plan changes. A separate approved staging client and callback for preview are still required before preview sign-in is enabled.

**API, database and collectors (commissioned 2026-12-12, see `deploy/README.md`):**
- **Stack:** API `d5c733b` with PostgreSQL 17 runs on the Oracle host as Compose project `onesa-security-production`, on loopback port 18088.
- **Roles:** migrations 001–003 were applied by the migration owner. The runtime role `onesa_api` is neither superuser nor BYPASSRLS, and FORCE RLS is on all 11 tables.
- **Ingress:** `security-api.onesa.eu` goes through the existing Cloudflare tunnel.
- **Collectors:** mTLS ingress through `security-collector.onesa.eu`, qualified live on 2026-12-12. A real Linux test host's failed SSH sign-ins raised an alert, and bad certificates were refused. See `COLLECTOR_INGRESS.md`.
- **Backups:** nightly dumps are kept 14 days, and a restore was checked. They are not off-site.

The original requirement follows. Deploy the reviewed FastAPI image on the existing Onesa Oracle backend through a tested private service account. Apply migrations 001 → 002 → 003 with a **different migration owner** from the runtime `NOBYPASSRLS` database role. Validate backup/restore and the restricted API container `/readyz` using the real database. Implement a trusted TLS/mTLS ingress for collector traffic; client-supplied TLS headers cannot constitute certificate validation. Only after the service is independently healthy should the exact `security-api.onesa.eu` route and DNS record be configured.

**First tenant (done 2026-12-12):**
- **Organization:** Onesa UG, `fd7733fe-0057-45dc-aaa2-5eb812c2080f`. Onesa Identity has no organization model, so Security minted the UUID.
- **Owner:** `auth0|6afe5a449f2494c944291de2`, the owner's yahoo.com account, which also holds the Identity `security` administrator grant.
- **Vercel:** Production now has `ONESA_API_ORIGIN` and `ONESA_ORGANIZATION_ID`.

The original requirement follows. Bootstrap the approved stable Onesa UG tenant UUID and actual verified Auth0 subject using `app.bootstrap` on the commissioned database. The Onesa Identity `security` grant is distinct from tenant membership; both must be verified for the intended user and operator roles. Add `ONESA_ORGANIZATION_ID` and `ONESA_API_ORIGIN` to the Vercel project **only after** that deployment and grants exist.

The Security API requires the signed Onesa product assertion and checks current tenant membership on every request. Verify that the production client supplies a signed Onesa MFA timestamp for analysts, tenant administrators and owners. Collector administration, guardrail policy changes and remediation approval require a completed factor within five minutes. Exercise missing and expired factors alongside a successful reauthentication before activating the client.

## Acceptance sequence

1. GitHub Actions on the exact source commit: 3/3 jobs green, including real disposable PostgreSQL RLS, actual Docker image, source security scans, Next.js build and fail-closed runtime tests
2. Vercel custom domain HTTPS, certificate and authenticated routing, with Vercel deployment protection still enabled
3. Signed live Onesa account login and owner product grant, valid API audience, tenant membership and forbidden cross-tenant access tests
4. Real API request → PostgreSQL event/finding → alert → analyst case workflow with appropriate audit records, plus verified collector TLS/agent revocation
5. Backup/restore, operational monitoring, hostile-input/mTLS/tenant pen-test, latency and recovery evidence; only then issue an evidence-backed customer GO

Do not mark anonymous redirect, webpage build, historical CI or synthetic telemetry as evidence of working production security.
