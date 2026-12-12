#!/bin/sh
# Onesa Security nightly logical backup (custom format), kept 14 days.
set -eu
dir=/var/lib/onesa/security/backups
install -d -m 700 "$dir"
out="$dir/onesa_security-$(date -u +%Y%m%dT%H%M%SZ).dump"
docker exec onesa-security-db pg_dump -U postgres -d onesa_security -Fc > "$out.partial"
mv "$out.partial" "$out"
chmod 600 "$out"
find "$dir" -name 'onesa_security-*.dump' -mtime +14 -delete
echo "backup written: $(basename "$out") $(stat -c %s "$out") bytes"
