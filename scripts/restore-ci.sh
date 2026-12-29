#!/usr/bin/env bash
# Disposable CI service only. Writers must have stopped before this check.
set -euo pipefail
: "${PG_TEST_CONTAINER:?test container required}"
: "${PG_TEST_OWNER:?test owner required}"
: "${PG_TEST_DB:?test database required}"
: "${PG_TEST_RUNTIME:?restricted login required}"
for name in "$PG_TEST_OWNER" "$PG_TEST_DB" "$PG_TEST_RUNTIME"; do
  [[ "$name" =~ ^[a-z][a-z0-9_]{0,62}$ ]] || exit 2
done
[[ "$PG_TEST_CONTAINER" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]+$ ]] || exit 2
[[ "$PG_TEST_OWNER" != "$PG_TEST_RUNTIME" ]] || exit 2
target="cs_restore_$(openssl rand -hex 10)"
pg() { docker exec -i "$PG_TEST_CONTAINER" "$@"; }
sql() { pg psql -XAtq -v ON_ERROR_STOP=1 -U "$PG_TEST_OWNER" -d "$1" -c "$2"; }
pg createdb -U "$PG_TEST_OWNER" "$target"
# Register cleanup only after this invocation successfully created a unique database.
trap 'pg dropdb -U "$PG_TEST_OWNER" "$target"' EXIT
pg pg_dump -Fc -U "$PG_TEST_OWNER" "$PG_TEST_DB" |
  pg pg_restore --exit-on-error -U "$PG_TEST_OWNER" -d "$target"
tables=$(sql "$PG_TEST_DB" "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")
[[ -n "$tables" && "$tables" == "$(sql "$target" "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")" ]]
# Sort the serialized rows before comparing. No row contents or digests go to logs.
fingerprint() {
  local database=$1 table
  while read -r table; do
    [[ "$table" =~ ^[a-z][a-z0-9_]+$ ]] || return 1
    printf "SELECT '%s';\n" "$table"
    printf 'COPY (SELECT row_to_json(t)::text AS row FROM public."%s" t ORDER BY 1) TO STDOUT;\n' "$table"
  done <<<"$tables" | pg psql -XAtq -v ON_ERROR_STOP=1 -U "$PG_TEST_OWNER" "$database" | sha256sum
}
original=$(fingerprint "$PG_TEST_DB")
restored=$(fingerprint "$target")
[[ "$original" == "$restored" ]] || { echo "Restored rows differ"; exit 1; }
[[ "$(sql "$target" 'SELECT count(*) FROM operations_journal')" -gt 0 ]]
[[ "$(sql "$target" "SET ROLE $PG_TEST_RUNTIME; SELECT count(*) FROM operations_journal")" == 0 ]]
echo "Restore verified across $(wc -l <<<"$tables") tables. Unscoped runtime journal is empty."
