# Collector mTLS ingress

Collectors write to the API only through `security-collector.onesa.eu`. A request
counts as mTLS-verified only when Cloudflare's edge has verified the client
certificate and the API has checked the edge's signature over that result.
Headers a caller sends are never trusted.

## Path of a collector request

1. **TLS at Cloudflare's edge.** The collector connects to `security-collector.onesa.eu`
   with its client certificate. mTLS is enabled for that hostname, so the edge
   asks for a certificate and checks it against the account's
   **Cloudflare-managed CA**. This works on the Free plan.
2. **Worker `onesa-security-collector-ingress`**, route `security-collector.onesa.eu/*`,
   source `deploy/cloudflare/collector-ingress.js`:
   - It refuses with 403 unless the certificate was presented, verified
     (`SUCCESS`) and **not revoked**. The edge does not block revoked
     Cloudflare-managed certificates by itself.
   - It allows only `POST` to the four collector write paths. Anything else gets 404.
   - It replaces any client-supplied `onesa-collector-assertion` header with its
     own: `v1.<claims>.<Ed25519 signature>`.
     - The claims carry the certificate subject (RFC 2253), its SHA-256
       fingerprint and serial, and the host, method, path and time.
     - The private key exists only as the Worker secret `INGRESS_SIGNING_KEY`.
       It was generated inside Cloudflare and was never written anywhere else.
3. **Tunnel.** The request goes from the Worker to the origin, which is the shared
   tunnel `onesa-oracle-production-api`, then to `http://127.0.0.1:18088`.
   That is the same loopback API as `security-api.onesa.eu`.
4. **API middleware.** `services/api/app/ingress.py` verifies the signature with
   `COLLECTOR_INGRESS_PUBLIC_KEY`.
   - It requires `host == COLLECTOR_INGRESS_HOST`, the same method and path as
     the request, and an assertion at most 60 seconds old.
   - It removes the header in every case.
   - Only on success does it set the ASGI scope keys `onesa.mtls_verified` and
     `onesa.mtls_subject`. A scope key preset by anything else is discarded.
5. **Collector authorization.** `app.auth.authorize_collector` requires, in addition
   to the existing unexpired, unrevoked collector credential:
   - a verified assertion;
   - a certificate subject of exactly `CN=onesa-security-collector:<collector id>`.

   The CA is shared across the Cloudflare account, so a valid certificate
   issued for anything else is refused ("Client certificate was not issued to
   this collector").

A request sent to `security-api.onesa.eu`, or any request without a valid
signature, is refused with `403 Collector mutual TLS verification required`.

## Enrolling a collector

1. **On the collector host,** generate a credential and keep it in a 0600 file.
   Its form is `<tenant id>.<random secret>`, and the secret has at least 40
   bytes from a CSPRNG. Only its SHA-256 digest leaves the host.
2. **Create the collector.** Either path works:
   - An admin with a recent MFA sign-in calls `POST /v1/collectors`.
   - An operator on the API host runs
     `python -m app.enroll_collector --org-id <tenant> --name <name> --credential-sha256 <digest>`.
     It runs in a one-off container from the deployed image, as the runtime
     role, with RLS on. It writes a `collector.created` audit entry from
     `operator:offline-enrollment`, and prints the collector id and the
     certificate subject to request.
   - Either way, the credential expires after at most 7 days.
3. **Request the certificate.** On the collector host, generate a key and a CSR
   whose subject is only `CN=onesa-security-collector:<collector id>`. The key
   stays on the host, mode 0600.
4. **Have Cloudflare sign it.** A Cloudflare account admin signs the CSR:
   `POST /zones/<zone>/client_certificates` with `{csr, validity_days}`.
   Keep the validity short; the qualification certificates use 30 days. Install
   the returned certificate on the host.
5. **Run the agent:**
   ```sh
   collector.py --api https://security-collector.onesa.eu --credential-file <token> \
       --client-cert <cert.pem> --client-key <key.pem>
   ```

## Revoking a collector

Do both:

1. **Revoke the credential:** `POST /v1/collectors/<id>/revoke` (admin).
   The API then answers 401.
2. **Revoke the certificate:** `DELETE /zones/<zone>/client_certificates/<certificate id>`.
   The Worker then refuses at the edge.

## Rotating the edge signing key

1. Generate a new key inside Cloudflare.
2. Upload the Worker again with the new `INGRESS_SIGNING_KEY`.
3. Set the new public key as `COLLECTOR_INGRESS_PUBLIC_KEY` in
   `/etc/onesa/security/api.env`.
4. Roll the API.

Until the API has rolled, collector writes are refused, so nothing fails open.

## Limits

- **Infrastructure trust.** Trust rests on Cloudflare's certificate check and on
  the secrecy of the Worker key. Anyone who can administer the Cloudflare
  account can issue certificates and change the Worker.
- **Replay window.** The assertion is not bound to the request body. Replaying a
  signed request within 60 seconds would still need the collector's credential.
- **Certificate quota.** The Free plan allows 100 active Cloudflare-managed client
  certificates per zone.
- **Agent scope.** The Linux preview agent is not a hardened endpoint agent; see
  `agents/linux/README.md`.
