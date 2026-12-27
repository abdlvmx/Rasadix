"""Install published images with no sources, then switch from SHA to channel."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def verify(edition, commit):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "scripts").mkdir()
        for name in ("compose.ghcr.yaml", "scripts/compose-update.sh"):
            shutil.copyfile(ROOT / name, base / name)
        env = dict(os.environ, COMPOSE_PROJECT_NAME="rasadix-pull-" + secrets.token_hex(6),
                   COMPOSE_FILE=str(base / "compose.ghcr.yaml"), COMPOSE_DISABLE_ENV_FILE="1",
                   RASADIX_BIND="127.0.0.1", RASADIX_PORT="0", RASADIX_EDITION=edition,
                   RASADIX_TAG="sha-" + commit[:12], RASADIX_SNAPSHOT_DIR=str(base / "snapshots"),
                   NETADMIN_ALLOW="", NETADMIN_PUBLIC_URL="", NETADMIN_TLS_KEY="", NETADMIN_TLS_CERT="")

        def run(*cmd):
            return subprocess.check_output(cmd, cwd=base, env=env, text=True).strip()

        def dc(*args):
            return run("docker", "compose", *args)

        def inside(*args):
            return dc("exec", "-T", "server", *args)

        def install():
            run("sh", "scripts/compose-update.sh", "--ghcr")
            inside("rasadix", "-healthcheck")
            assert inside("rasadix", "-edition") == edition
            assert inside("rasadix", "-embedded-agent-edition") == edition
            assert commit[:12] in inside("rasadix", "-version")
            if edition == "events":
                inside("test", "-s", "security-events.db")

        try:
            assert "build" not in json.loads(dc("config", "--format", "json"))["services"]["server"]
            install()
            original = dc("ps", "-q", "server")
            inside("sh", "-ec", "mkdir -p packages; echo example > packages/fixture")
            original_data = inside("sha256sum", "config.json", "packages/fixture")
            env["RASADIX_TAG"] = "dev"
            install()
            assert original != dc("ps", "-q", "server")
            assert original_data == inside("sha256sum", "config.json", "packages/fixture")
            assert len(list(base.glob("snapshots/*/data.tar.gz"))) == 1
            print(edition, "GHCR install, update and persisted data passed", flush=True)
        finally:
            dc("down", "--volumes")


if __name__ == "__main__":
    for edition in ("standard", "events"):
        verify(edition, sys.argv[1])
