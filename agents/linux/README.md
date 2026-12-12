# Linux inventory collector (development preview)

Reads `/etc/machine-id` (only a SHA-256-derived opaque reference is sent), hostname and platform family, and posts an **actual** inventory snapshot to the Onesa Security API. Requires Python 3.11+, HTTPS, a pre-enrolled, short-lived collector credential stored in a file mode `0600`. Use only on machines where monitoring is authorized.

```sh
python3 collector.py --api https://security-collector.onesa.eu --credential-file /private/path/collector.token \
    --client-cert /private/path/collector.crt --client-key /private/path/collector.key \
    [--auth-log /var/log/auth.log --since-minutes 15] [--read-only-ssh-posture]
```

- **Client certificate (`--client-cert` / `--client-key`).** Production writes go
  only through the collector ingress, which requires a client certificate issued
  to this collector. Enrollment and certificate issuance are described in
  `docs/security/COLLECTOR_INGRESS.md`. The key file must be mode `0600`.
- **Failed SSH sign-ins (`--auth-log`, opt-in, read-only).** Reports `Failed
  password/publickey/keyboard-interactive` lines from sshd as `auth.failure`
  events. Three for the same user within 5 minutes raise the
  "Repeated authentication failures" alert.
  - It reads only the last 5 MiB of the log, and only lines from the last
    `--since-minutes`.
  - It sends no source address, port or raw log text. A user name that is not a
    plausible Linux account name is sent as a hash.
  - Lines need rsyslog's RFC 3339 timestamps (the default since Ubuntu 23.10);
    traditional-format lines are skipped and counted. Reading `/var/log/auth.log`
    usually needs membership of the `adm` group, not root.

No root privilege required. This is not the native endpoint protection agent described in the product roadmap. It does not offer OS event subscriptions, offline buffering, signed updates, tamper protection, automatic patching, endpoint isolation, or Windows/macOS support. For a local nonproduction API, test only inside an isolated network explicitly configured with `COLLECTOR_REQUIRE_MTLS=false`.

For an opt-in, local eBPF activity sample on an authorized Linux test VM, see [Linux eBPF process activity](EBPF.md).
