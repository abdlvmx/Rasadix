"""End-to-end upgrade check in an isolated Docker Compose project."""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def verify(edition, tmp):
    project = "rasadix-test-" + secrets.token_hex(6)
    env = dict(os.environ, COMPOSE_PROJECT_NAME=project, COMPOSE_FILE=str(ROOT / "compose.yaml"),
               COMPOSE_DISABLE_ENV_FILE="1", RASADIX_BIND="127.0.0.1", RASADIX_PORT="0",
               RASADIX_EDITION=edition, RASADIX_VERSION="1.3.0-test.1",
               RASADIX_SNAPSHOT_DIR=str(tmp), NETADMIN_ALLOW="", NETADMIN_PUBLIC_URL="",
               NETADMIN_TLS_KEY="", NETADMIN_TLS_CERT="")
    password = secrets.token_hex(16) + "T2"

    def run(*args, **kwargs):
        return subprocess.run(args, cwd=ROOT, env=env, check=True, **kwargs)

    def dc(*args, **kwargs):
        return run("docker", "compose", *args, **kwargs)

    def output(*args):
        return dc(*args, stdout=subprocess.PIPE).stdout.decode().strip()

    def inside(*args):
        return output("exec", "-T", "server", *args)

    def authenticate(path):
        address = output("port", "server", "8765")
        assert address.startswith("127.0.0.1:")
        base = "http://" + address
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        with client.open(base + "/healthz", timeout=10) as res:
            assert res.headers["X-NetAdmin-Version"] == env["RASADIX_VERSION"]
        with client.open(base + path, timeout=10) as res:
            assert res.url == base + path
            token = re.search(r'name="csrf_token" value="([^"]+)"', res.read().decode()).group(1)
        form = urllib.parse.urlencode(dict(username="test-admin", password=password,
                                           organization_name=project, csrf_token=token)).encode()
        with client.open(base + path, data=form, timeout=15) as res:
            landing = "/events?tab=center" if edition == "events" else "/dashboard"
            assert res.url == base + landing, res.url

    try:
        dc("up", "-d", "--build", "--wait", "--wait-timeout", "120")
        authenticate("/setup")
        original = output("ps", "-q", "server")
        assert original and inside("id", "-u") == "10001"
        assert inside("rasadix", "-embedded-agent-edition") == edition
        inside("sh", "-ec", "umask 077; mkdir -p packages backups; echo sample > packages/test.bin; "
               "echo saved > backups/test.txt; test -f mfa.key || head -c 32 /dev/urandom > mfa.key")
        paths = ["config.json", "mfa.key", "packages/test.bin", "backups/test.txt"]
        files = inside("sha256sum", *paths)
        databases = ["netadmin.db"]
        if edition == "events":
            databases.append("security-events.db")
        inodes = inside("stat", "-c", "%i", *databases)

        env["RASADIX_VERSION"] = "1.3.0-test.2"
        run("sh", "scripts/compose-update.sh")
        assert original != output("ps", "-q", "server")
        assert inodes == inside("stat", "-c", "%i", *databases)
        assert files == inside("sha256sum", *paths)
        authenticate("/login")

        archive, = tmp.glob("*/data.tar.gz")
        with tarfile.open(archive) as snapshot:
            assert json.load(snapshot.extractfile("./config.json"))["organization_name"] == project
            for name in paths:
                assert snapshot.getmember("./" + name).size > 0
            for name in databases:
                db = tmp / name
                db.write_bytes(snapshot.extractfile("./" + name).read())
                with sqlite3.connect(db) as conn:
                    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)

        dc("down")
        dc("up", "-d", "--no-build", "--wait")
        assert files == inside("sha256sum", *paths)
        authenticate("/login")
        # Restore into a different volume without touching the original one.
        env["COMPOSE_PROJECT_NAME"] = project + "-restore"
        try:
            dc("build", "server")
            with archive.open("rb") as stream:
                dc("run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", "server", "-ec",
                   'cd /data; test -z "$(ls -A)"; tar -xzf -', stdin=stream)
            dc("up", "-d", "--no-build", "--wait")
            assert files == inside("sha256sum", *paths)
            authenticate("/login")
        finally:
            dc("down", "--volumes", "--rmi", "local")
            env["COMPOSE_PROJECT_NAME"] = project
        print(edition, "upgrade, snapshot, recreation and restore passed", flush=True)
    finally:
        # Only the randomly generated, disposable project has its volume removed.
        dc("down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    for selected in sys.argv[1:] or ["standard", "events"]:
        with tempfile.TemporaryDirectory() as directory:
            verify(selected, Path(directory))
