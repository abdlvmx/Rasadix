#!/bin/sh
# With --ghcr, install or update without source code or a local build.
set -eu
cd "$(dirname "$0")/.."
umask 077

case "$#" in
    0) mode=build ;;
    1) test "$1" = --ghcr || exit 2; mode=ghcr; export COMPOSE_FILE="$PWD/compose.ghcr.yaml" ;;
    *) exit 2 ;;
esac
running=$(docker compose ps --status running -q server)
if [ "$mode" = ghcr ]; then
    # Download before stopping the old version. Use the same image for the
    # snapshot and startup even if the registry is unavailable afterwards.
    docker compose pull server
    if [ -z "$running" ]; then
        state=$(docker compose run --rm --no-deps -T --entrypoint sh server -ec \
            'cd /data; if [ -z "$(ls -A)" ]; then echo empty; else echo existing; fi')
        if [ "$state" = empty ]; then
            exec docker compose up -d --no-build --pull never --wait --wait-timeout 240 server
        fi
    fi
else
    if [ -z "$running" ]; then
        echo 'Нет работающего сервера в этом проекте. Проверьте docker compose ps и имя проекта.' >&2
        exit 1
    fi
    docker compose build server
fi

dir=${RASADIX_SNAPSHOT_DIR:-snapshots}
mkdir -p "$dir"
snapshot=$(mktemp -d "$dir/rasadix-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
archive="$snapshot/data.tar.gz"

restart_old() {
    echo 'Снимок не завершён. Запускаю прежний контейнер.' >&2
    docker compose start server >&2 || true
}
if [ -n "$running" ]; then
    trap restart_old EXIT
    trap 'exit 1' HUP INT TERM
    docker compose stop server
fi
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
docker compose up -d --no-build --pull never --wait --wait-timeout 240 server
