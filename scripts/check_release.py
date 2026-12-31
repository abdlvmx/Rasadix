"""Check release members without extracting archives or reading runtime credentials."""
import argparse
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile


def allowed_source(name):
    path = PurePosixPath(name)
    if str(path) != name or ".." in path.parts or "\\" in name or ":" in name:
        return False
    if name.startswith(("cmd/agent/", "cmd/rasadix/", "internal/")):
        if path.suffix == ".go":
            return not name.endswith("_test.go")
    return (name.startswith("internal/web/templates/") and path.suffix == ".html"
            or name.startswith("internal/web/static/") and path.suffix in {".js", ".css", ".svg", ".ico"}
            or name == "internal/web/assets/install_agent.bat")


def check(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            names = []
            for item in archive.infolist():
                mode = stat.S_IFMT(item.external_attr >> 16)
                if item.is_dir() or mode not in (0, stat.S_IFREG):
                    raise ValueError(f"Unexpected ZIP entry: {item.filename}")
                names.append(item.filename)
        required = {"rasadix.exe", "agent.exe", "START-HERE.txt", "SHA256SUMS.txt"}
        allowed = required | ({"windows-events.md"} if "-Events-" in path.name else set())
    else:
        with tarfile.open(path, "r:gz") as archive:
            names = []
            for item in archive:
                if not item.isfile():
                    raise ValueError(f"Unexpected TAR entry: {item.name}")
                names.append(item.name)
        if path.name in {"Rasadix-Compose.tar.gz", "Rasadix-GHCR.tar.gz"}:
            prefix = path.name[:-7] + "/"
            if any(not name.startswith(prefix) for name in names):
                raise ValueError(f"Unexpected root in {path}")
            names = [name[len(prefix):] for name in names]
            required = {"compose.ghcr.yaml", "scripts/compose-update.sh", "README.md", ".env.example", "LICENSE"}
            if len(names) != len(set(names)):
                raise ValueError(f"Duplicate entries in {path}")
            if prefix == "Rasadix-Compose/":
                required.update({"Dockerfile", ".dockerignore", "compose.yaml", "go.mod", "go.sum",
                                 "cmd/agent/rsrc_windows_amd64.syso", "internal/agentbin/bin/PLACEHOLDER",
                                 "docs/install/ghcr.md", "internal/netscan/oui.csv", "cmd/rasadix/welcome.html",
                                 "cmd/rasadix/main.go", "cmd/agent/main.go"})
                names = [name for name in names if name in required or not allowed_source(name)]
        else:
            required = {"rasadix", "rasadix-agent", "SHA256SUMS.txt", "START-HERE.md"}
            if "-Events-" in path.name:
                required.add("windows-events.md")
                if "-linux-" in path.name:
                    required.add("linux-events.md")
        allowed = required
    if len(set(names)) != len(names) or not required <= set(names) <= allowed:
        raise ValueError(f"{path.name}: missing {required-set(names)}, unexpected {set(names)-allowed} or duplicates")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archives", type=Path, nargs="+")
    args = parser.parse_args()
    for archive in args.archives:
        check(archive)
    print(f"Checked {len(args.archives)} archives")
