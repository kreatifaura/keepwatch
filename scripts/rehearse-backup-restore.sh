#!/bin/sh
set -eu

if [ "${KEEPWATCH_BACKUP_REHEARSAL:-}" != "1" ]; then
    echo "Set KEEPWATCH_BACKUP_REHEARSAL=1 explicitly." >&2
    exit 2
fi

docker_bin=${DOCKER_BIN:-docker}
image=${KEEPWATCH_POSTGRES_IMAGE:-postgres:16-alpine}
work=$(mktemp -d "${TMPDIR:-/tmp}/keepwatch-backup-restore.XXXXXX")
suffix=$$
source_name="keepwatch-restore-source-$suffix"
target_name="keepwatch-restore-target-$suffix"

cleanup() {
    "$docker_bin" rm -f "$source_name" "$target_name" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM

for name in "$source_name" "$target_name"; do
    if "$docker_bin" inspect "$name" >/dev/null 2>&1; then
        echo "Refusing existing container: $name" >&2
        exit 2
    fi
done

start_database() {
    name=$1
    "$docker_bin" run -d --name "$name" \
        --network none \
        --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=256m \
        --tmpfs /tmp:rw,nosuid,nodev,size=64m \
        -e POSTGRES_PASSWORD=synthetic-rehearsal-only \
        "$image" >/dev/null

    attempts=0
    until "$docker_bin" exec "$name" pg_isready -U postgres >/dev/null 2>&1; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 30 ]; then
            echo "Disposable PostgreSQL did not become ready." >&2
            exit 1
        fi
        sleep 1
    done
}

start_database "$source_name"

"$docker_bin" exec "$source_name" psql -v ON_ERROR_STOP=1 -U postgres \
    -c "CREATE ROLE guardian_restore_test LOGIN" \
    -c "CREATE DATABASE guardian_restore OWNER guardian_restore_test"

"$docker_bin" exec "$source_name" psql -v ON_ERROR_STOP=1 -U postgres \
    -d guardian_restore \
    -c "CREATE TABLE restore_probe (id integer PRIMARY KEY, value integer NOT NULL CHECK (value > 0))" \
    -c "ALTER TABLE restore_probe OWNER TO guardian_restore_test" \
    -c "INSERT INTO restore_probe VALUES (1, 10), (2, 20), (3, 30)"

"$docker_bin" exec "$source_name" pg_dump -U postgres -Fc guardian_restore \
    >"$work/guardian_restore.dump"
printf '%s\n' 'CREATE ROLE guardian_restore_test LOGIN;' >"$work/roles.sql"

mkdir "$work/config-source" "$work/config-restored"
printf '%s\n' 'synthetic=true' >"$work/config-source/application.env"
tar -C "$work/config-source" -czf "$work/application-config.tar.gz" .

"$docker_bin" rm -f "$source_name" >/dev/null

start_database "$target_name"

"$docker_bin" exec -i "$target_name" psql -v ON_ERROR_STOP=1 -U postgres \
    <"$work/roles.sql"
"$docker_bin" exec "$target_name" createdb -U postgres \
    -O guardian_restore_test guardian_restore
"$docker_bin" exec -i "$target_name" pg_restore -U postgres \
    --exit-on-error -d guardian_restore <"$work/guardian_restore.dump"

rows=$("$docker_bin" exec "$target_name" psql -U postgres \
    -d guardian_restore -At -c "SELECT count(*) FROM restore_probe")
total=$("$docker_bin" exec "$target_name" psql -U postgres \
    -d guardian_restore -At -c "SELECT sum(value) FROM restore_probe")
owner=$("$docker_bin" exec "$target_name" psql -U postgres \
    -d guardian_restore -At -c \
    "SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='restore_probe'")

test "$rows" = 3
test "$total" = 60
test "$owner" = guardian_restore_test

tar -C "$work/config-restored" -xzf "$work/application-config.tar.gz"
cmp "$work/config-source/application.env" "$work/config-restored/application.env"

echo "Synthetic PostgreSQL and configuration restore rehearsal: PASS"
