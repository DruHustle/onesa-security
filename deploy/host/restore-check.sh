#!/bin/sh
# Restore the newest backup into a scratch database and compare row counts with live. Drops the scratch DB after.
set -eu
latest=$(ls -1t /var/lib/onesa/security/backups/onesa_security-*.dump | head -1)
docker exec onesa-security-db psql -qX -U postgres -d postgres -c 'DROP DATABASE IF EXISTS restore_check' -c 'CREATE DATABASE restore_check'
docker exec -i onesa-security-db pg_restore -U postgres -d restore_check --no-owner --exit-on-error < "$latest"
q="SELECT string_agg(relname || '=' || n, ',' ORDER BY relname) FROM (SELECT c.relname, (xpath('/row/n/text()', query_to_xml('SELECT count(*) AS n FROM public.' || quote_ident(c.relname), false, true, '')))[1]::text AS n FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r') t"
live=$(docker exec onesa-security-db psql -qAtX -U postgres -d onesa_security -c "$q")
restored=$(docker exec onesa-security-db psql -qAtX -U postgres -d restore_check -c "$q")
docker exec onesa-security-db psql -qX -U postgres -d postgres -c 'DROP DATABASE restore_check'
if [ "$live" = "$restored" ]; then echo "restore check OK from $(basename "$latest"): $restored"; else echo "restore check MISMATCH: live=$live restored=$restored"; exit 1; fi
