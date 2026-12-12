# Onesa Security — Oracle API deployment

**Restricted engineering deployment, not a customer release.** The API runs on the
Onesa Oracle host for the owner's own Onesa UG workspace (commissioned 2026-12-12,
see `docs/security/RELEASE_DECISION.md`). Customer GO still needs the open gates
listed there. Keep Vercel Authentication on `security.onesa.eu` until then.

## Production host stack (as commissioned)

- **Compose project `onesa-security-production`** from `deploy/compose.host.yaml`,
  installed as `/etc/onesa/security/compose.host.yaml` (root, 0600). It has two containers:
  - `onesa-security-db`: pinned local PostgreSQL 17 image. It listens on localhost
    inside its own network namespace, with a named volume `pgdata`.
  - `onesa-security-api`: shares the db's network namespace, so no Docker
    network is created (the host's address pools are exhausted). It runs
    read-only, as UID 10001, with `cap_drop: ALL`.
  - The API is published on host **loopback only**: `127.0.0.1:18088`.
- **Host files in `/etc/onesa/security/`** (root, 0700 directory, 0600 files; never in Git):
  - `deploy.env`: `ONESA_SECURITY_IMAGE`, `ONESA_SECURITY_DB_IMAGE` and
    `ONESA_SECURITY_HOST_PORT`.
  - `db.env`: the PostgreSQL superuser password. That superuser is the
    migration owner and also runs the offline bootstrap.
  - `api.env`: `DATABASE_URL` for the runtime role `onesa_api` (`NOBYPASSRLS`,
    not superuser), `OIDC_ISSUER=https://auth.onesa.eu/`, and
    `OIDC_AUDIENCE=https://api.portal.onesa.eu` (the shared-client exception in
    `docs/security/COMMISSIONING_CONTRACT.md`), and the collector ingress
    `COLLECTOR_INGRESS_PUBLIC_KEY` (the edge Worker's public Ed25519 key) and
    `COLLECTOR_INGRESS_HOST=security-collector.onesa.eu`.
  - `schema-grants.sql`, the runtime rights:
    - `onesa_api` gets SELECT, INSERT and UPDATE;
    - except no UPDATE on `audit_entries`;
    - and no INSERT or UPDATE on `organizations` or `memberships`.
- **Migrations** `001` → `002` → `003` were applied once to the new database
  by the migration owner. Any later migration (for example `004_*`) must be
  applied by the migration owner **before** rolling an API image that requires it,
  because `/readyz` checks the expected tables and FORCE RLS.
  - `004_member_profiles.sql` (display names) is required by any API image that
    includes it. It creates `member_profiles` with FORCE RLS and grants
    `onesa_api` SELECT, INSERT and UPDATE on that table only.
- **Ingress**: Cloudflare tunnel `onesa-oracle-production-api` routes
  `security-api.onesa.eu → http://127.0.0.1:18088`, ahead of the 404 catch-all.
  DNS is a proxied CNAME to the tunnel.
  - Collectors write only through `security-collector.onesa.eu`, which uses the
    same tunnel and port. Cloudflare checks the client certificate there, and the
    Worker `onesa-security-collector-ingress` signs what it verified; see
    `docs/security/COLLECTOR_INGRESS.md`. Collector writes sent to
    `security-api.onesa.eu` are refused.
  - User endpoints require a signed Onesa token (`products == ["security"]`)
    plus tenant membership.
- **Web app**: Vercel Production has
  - `ONESA_API_ORIGIN=https://security-api.onesa.eu`;
  - `ONESA_ORGANIZATION_ID` set to the Onesa UG tenant UUID.

  Preview has neither.

## Rolling the API to a reviewed commit

1. Merge through a PR with green required checks.
2. Build the image on the host from that commit's `services/api` tree
   (`docker build`). Record the tree hash, and tag the image
   `onesa-security-api:<commit[0:12]>`.
3. Under `sudo flock /var/lib/onesa/portfolio-deploy.lock`:
   1. Back up `deploy.env` and take a `pg_dump`.
   2. Point `ONESA_SECURITY_IMAGE` at the new tag.
   3. Run `docker compose --env-file /etc/onesa/security/deploy.env -f
      /etc/onesa/security/compose.host.yaml up -d --no-deps api`.
   4. Wait for `GET http://127.0.0.1:18088/readyz` to return `{"status":"ready"}`.
      If it doesn't, restore the backed-up `deploy.env` and run the same command.
4. Check `https://security-api.onesa.eu/readyz` and the web app's
   `/api/readyz`, which reports `backend: ready`.

Never use `:latest`. Never map the port publicly. Never connect the API as a
superuser or BYPASSRLS role.

## First tenant

`python -m app.bootstrap --org-id <uuid> --org-name <name> --owner-sub <sub>`.

- It runs in a one-off container from the deployed image, in the db's network
  namespace, with `DATABASE_URL` for the migration owner passed through the
  environment.
- It creates one organization and its first owner, and refuses to overwrite an
  existing organization.
- A grant in Onesa Identity is separate from tenant membership. A user needs
  both: Identity issues the `security` product, and Security checks membership.

## Further members

`python -m app.add_member --org-id <uuid> --subject <sub> --role <viewer|analyst|admin|owner>`.

- Run it the same way as the bootstrap: a one-off container from the deployed
  image, as the migration owner. The runtime role cannot write memberships.
- It adds one member and writes a `membership.created` audit entry, shown in
  the workspace's Audit trail.
- It never changes an existing member's role, so a typo cannot promote or
  demote anyone. The person also needs the `security` grant in Onesa Identity.

## Backups

- **Nightly:** `deploy/host/backup.sh` runs from `onesa-security-backup.timer`
  (03:40 UTC). It writes custom-format dumps to `/var/lib/onesa/security/backups`
  (0600) and keeps them for 14 days.
- **Restore check:** `deploy/host/restore-check.sh` restores the newest dump into
  a scratch database and compares row counts with live.
- **Gap:** dumps are on the VM's own disk only. An off-site copy is still open.

## Rollback

- **API only:** restore the previous `deploy.env`, which pins the previous image
  tag kept on the host, then run `up -d --no-deps api`.
- **Whole stack:** run `docker compose ... down`. This keeps the `pgdata` volume.
- **Ingress:** remove the `security-api.onesa.eu` tunnel rule and its DNS record.
