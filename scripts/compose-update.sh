#!/bin/sh
# Run from this release's source tree. No git operations or volume removal.
set -eu
cd "$(dirname "$0")/.."
umask 077

if [ -z "$(docker compose ps --status running -q server)" ]; then
    echo 'Нет работающего сервера в этом проекте. Проверьте docker compose ps и имя проекта.' >&2
    exit 1
fi

# Fail the build while the old container is still serving requests.
docker compose build server
dir=${RASADIX_SNAPSHOT_DIR:-snapshots}
mkdir -p "$dir"
snapshot=$(mktemp -d "$dir/rasadix-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
archive="$snapshot/data.tar.gz"

restart_old() {
    echo 'Снимок не завершён. Запускаю прежний контейнер.' >&2
    docker compose start server >&2 || true
}
trap restart_old EXIT
trap 'exit 1' HUP INT TERM
docker compose stop server
# No live SQLite writer while tar reads the databases and any WAL files.
docker compose run --rm --no-deps -T --entrypoint /bin/sh server -ec '
    cd /data
    test -s netadmin.db && test -s config.json || exit 1
    exec tar -czf - .
' >"$archive.partial"
tar -tzf "$archive.partial" >/dev/null
mv "$archive.partial" "$archive"
trap - EXIT HUP INT TERM
printf 'Полная копия данных до обновления: %s\n' "$archive"
docker compose up -d --no-build --wait --wait-timeout 240 server
