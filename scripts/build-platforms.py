"""Build standalone platform bundles. macOS agents require Apple's native SDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "platforms"
TARGETS = ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64")


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(path, target, version, tag, overlay=None):
    system, arch = target.split("-")
    env = dict(os.environ, PWD=str(ROOT), GOOS=system, GOARCH=arch,
               CGO_ENABLED="1" if system == "darwin" else "0")
    args = ["go", "build", "-trimpath", "-tags=" + tag,
            "-ldflags", "-s -w -X rasadix/internal/version.Value=" + version]
    if overlay:
        args += ["-overlay", str(overlay)]
    subprocess.run(args + ["-o", str(path), "./cmd/rasadix" if overlay else "./cmd/agent"],
                   cwd=ROOT, env=env, check=True)


def bundle(stage, target, version, edition):
    tag = "securityevents" if edition == "events" else "standard"
    windows = target == "windows-amd64"
    product = "Rasadix-Events" if edition == "events" else "Rasadix"
    work = stage / edition
    work.mkdir(exist_ok=True)
    win_agent = work / "agent.exe"
    if not win_agent.exists():
        build(win_agent, "windows-amd64", version, tag)
    # A private overlay prevents races between concurrent editions and preserves
    # a developer's existing internal/agentbin/bin/agent.exe.
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {
        str(ROOT / "internal/agentbin/bin/agent.exe"): str(win_agent)}}), encoding="utf-8")
    dest = work / target
    dest.mkdir()
    server = dest / ("rasadix.exe" if windows else "rasadix")
    agent = dest / ("agent.exe" if windows else "rasadix-agent")
    if windows:
        shutil.copy2(win_agent, agent)
    else:
        build(agent, target, version, tag)
    build(server, target, version, tag, overlay)
    native = platform.system().lower() + "-" + {"x86_64": "amd64", "arm64": "arm64",
                                              "aarch64": "arm64"}.get(platform.machine(), "")
    if native == target:
        for path, flag, expected in ((server, "-edition", edition),
                                     (server, "-embedded-agent-edition", edition),
                                     (agent, "-edition", edition), (agent, "-version", version)):
            if subprocess.check_output([str(path), flag], text=True).strip() != expected:
                raise RuntimeError(f"Incorrect {flag} for {path}")
    if edition == "events":
        shutil.copy2(ROOT / "docs/guides/windows-events.md", dest / "windows-events.md")
    if windows:
        shutil.copy2(ROOT / "docs/install/windows-first-start.txt", dest / "START-HERE.txt")
    else:
        docs_url = "https://github.com/abdlvmx/Rasadix/blob/main/docs/"
        guide = (ROOT / "docs/install/platforms.md").read_text(encoding="utf-8")
        guide = guide.replace("](docker.md)", f"]({docs_url}install/docker.md)")
        if edition == "events" and target.startswith("linux-"):
            guide = guide.replace("](../guides/linux-events.md)", "](linux-events.md)")
            events = (ROOT / "docs/guides/linux-events.md").read_text(encoding="utf-8")
            events = events.replace("](../install/platforms.md#", "](START-HERE.md#")
            for page in ("../install/https.md", "events.md", "../install/ghcr.md"):
                events = events.replace(f"]({page}", f"]({docs_url}{page[3:] if page.startswith('../') else 'guides/' + page}")
            (dest / "linux-events.md").write_text(events, encoding="utf-8")
        else:
            guide = guide.replace("](../guides/linux-events.md)", f"]({docs_url}guides/linux-events.md)")
        (dest / "START-HERE.md").write_text(guide, encoding="utf-8")
    (dest / "SHA256SUMS.txt").write_text("".join(
        f"{checksum(p)}  {p.name}\n" for p in (server, agent)), encoding="ascii")
    name = product + "-" + target.replace("darwin", "macOS") + (".zip" if windows else ".tar.gz")
    archive = work / name
    if windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for path in sorted(dest.iterdir()):
                z.write(path, path.name)
    else:
        with tarfile.open(archive, "w:gz", compresslevel=5) as z:
            for path in sorted(dest.iterdir()):
                z.add(path, arcname=path.name)
    archive.replace(OUT / name)
    return OUT / name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--targets", nargs="+", choices=TARGETS, required=True)
    parser.add_argument("--edition", choices=["standard", "events", "all"], default="all")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?", args.version):
        parser.error("invalid version")
    if "darwin" in " ".join(args.targets) and platform.system() != "Darwin":
        parser.error("build macOS agents on a Mac with Xcode Command Line Tools")
    OUT.mkdir(parents=True, exist_ok=True)
    editions = ("standard", "events") if args.edition == "all" else (args.edition,)
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        sums = []
        for edition in editions:
            for target in dict.fromkeys(args.targets):
                print("Building", edition, target, flush=True)
                path = bundle(Path(tmp), target, args.version, edition)
                sums.append(f"{checksum(path)}  {path.name}\n")
        (OUT / "SHA256SUMS.txt").write_text("".join(sums), encoding="ascii")


if __name__ == "__main__":
    main()
