"""Pack only the server build inputs and operator files, never the data directory."""
import argparse
import io
from pathlib import Path
import re
import subprocess
import tarfile

from check_release import allowed_source

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-list", type=Path, help="NUL-separated allowlist for a reviewed source snapshot")
    args = parser.parse_args()
    version = args.version
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?", version):
        parser.error("invalid version")

    files = {"Dockerfile", ".dockerignore", ".env.example", "compose.yaml", "go.mod", "go.sum",
             "LICENSE", "scripts/compose-update.sh", "cmd/rasadix/welcome.html",
             "cmd/agent/rsrc_windows_amd64.syso", "internal/agentbin/bin/PLACEHOLDER",
             "internal/netscan/oui.csv", "docs/install/docker.md"}
    roots = ("cmd/agent", "cmd/rasadix", "internal")
    if args.source_list:
        tracked = args.source_list.read_bytes().decode()
    else:
        def paths(*flags):
            return subprocess.check_output(["git", "ls-files", "-z", *flags, "--", *roots],
                                           cwd=ROOT, text=True)
        tracked = paths()
        for name in paths("--others", "--exclude-standard").split("\0"):
            if name.endswith(".go") and not name.endswith("_test.go") or name.startswith("internal/web/"):
                parser.error(f"Untracked input {name}. Review sources and supply --source-list.")
    for name in tracked.split("\0"):
        if not name:
            continue
        if not name.startswith(tuple(root + "/" for root in roots)) or ".." in Path(name).parts or (ROOT / name).resolve() != ROOT / name:
            parser.error(f"Invalid source path: {name}")
        if allowed_source(name):
            files.add(name)
        elif name.startswith(("internal/web/assets/", "internal/web/static/", "internal/web/templates/")):
            parser.error(f"Unexpected web resource: {name}")

    channel = version.replace("+", "_")
    files.update({"compose.ghcr.yaml", "docs/install/ghcr.md"})
    pack("Rasadix-Compose", files, version, channel)
    pack("Rasadix-GHCR", {"compose.ghcr.yaml", "scripts/compose-update.sh",
                          "docs/install/ghcr.md", ".env.example", "LICENSE"}, version, channel)


def pack(bundle, files, version, channel):
    target = ROOT / "dist" / (bundle + ".tar.gz")
    target.parent.mkdir(exist_ok=True)
    with tarfile.open(target, "w:gz") as archive:
        for name in sorted(files):
            path = ROOT / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Expected regular file: {name}")
            data = path.read_bytes()
            if name == "compose.yaml":
                data, count = re.subn(rb"RASADIX_VERSION:-[^}]+", b"RASADIX_VERSION:-" + version.encode(), data)
                if count != 1:
                    raise ValueError("Missing version default in compose.yaml")
            if name == "compose.ghcr.yaml":
                data = data.replace(b"RASADIX_TAG:-dev", b"RASADIX_TAG:-" + channel.encode())
            readme = "docs/install/docker.md" if bundle == "Rasadix-Compose" else "docs/install/ghcr.md"
            output = "README.md" if name == readme else name
            info = tarfile.TarInfo(f"{bundle}/{output}")
            info.mode = 0o755 if name.endswith(".sh") else 0o644
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    print(target)


if __name__ == "__main__":
    main()
