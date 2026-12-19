#!/usr/bin/env python3
"""Select a trusted main build and inspect its archives without executing them."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path], text=True))


def select(repo, sha, read=api):
    if not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("expected a full commit")
    root = f"repos/{repo}/actions"
    runs = read(f"{root}/workflows/ci.yml/runs?event=push&branch=main&head_sha={sha}")
    for run in runs["workflow_runs"]:
        if not (run["path"] == ".github/workflows/ci.yml" and run["run_attempt"] == 1
                and run["event"] == "push" and run["head_sha"] == sha and run["head_branch"] == "main"
                and run["repository"]["full_name"] == run["head_repository"]["full_name"] == repo
                and run["status"] == "completed" and run["conclusion"] == "success"):
            continue
        run_id = int(run["id"])
        artifacts = read(f"{root}/runs/{run_id}/artifacts")["artifacts"]
        matches = [a for a in artifacts if a["name"] == f"framework-{sha}" and not a["expired"]]
        if not matches:
            continue
        item, = matches
        origin = item["workflow_run"]
        if not (origin["id"] == run_id and origin["head_sha"] == sha and origin["head_branch"] == "main"
                and origin["repository_id"] == origin["head_repository_id"] == run["repository"]["id"]
                and re.fullmatch("sha256:[0-9a-f]{64}", item["digest"])):
            raise ValueError("inconsistent archive origin or digest")
        return run_id, int(item["id"])
    return None


def archive_files():
    """The exact public payload beside the executable, taken from the checkout."""
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", "docs"]).decode().split("\0")
    return {Path(name).as_posix(): Path(name).read_bytes()
            for name in ["LICENSE", "NOTICE", "README.md", *filter(None, paths)]}


def copy_verified_binary(archive, binary, system, expected):
    # Never extract member paths. Every document must match the checkout,
    # and every expected name must appear exactly once.
    executable = "benmore.exe" if system == "windows" else "benmore"
    remaining = set(expected) | {executable}

    def accept(name, regular, open_member):
        if not regular or name not in remaining:
            raise ValueError("unexpected, duplicate or non-regular archive member")
        remaining.remove(name)
        with open_member() as source:
            if name == executable:
                with binary.open("xb") as out:
                    shutil.copyfileobj(source, out)
            elif source.read(len(expected[name]) + 1) != expected[name]:
                raise ValueError("archive document differs from source")

    if system == "windows":
        with zipfile.ZipFile(archive) as bundle:
            for member in bundle.infolist():
                mode = member.external_attr >> 16
                regular = not member.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                accept(member.filename, regular, lambda: bundle.open(member))
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            for member in bundle:
                accept(member.name, member.isfile(), lambda: bundle.extractfile(member))
    if remaining:
        raise ValueError("incomplete archive")


def inspect_binary(archive, revision, version, system, arch):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "binary"
        copy_verified_binary(archive, binary, system, archive_files())
        subprocess.run(["bash", "scripts/check-release-provenance.sh", binary, revision, version], check=True)
        metadata = subprocess.check_output(["go", "version", "-m", binary], text=True)
        for key, expected in (("GOOS", system), ("GOARCH", arch)):
            if re.findall(rf"^\s*build\t{key}=(.*)$", metadata, re.M) != [expected]:
                raise ValueError(f"wrong {key} for {archive.name}")


def verify(folder, tag):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("expected stable tag")
    version = tag[1:]
    if f'var version = "{version}"' not in Path("main.go").read_text().splitlines():
        raise ValueError("tag differs from source version")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    targets = {(system, arch) for system in ("darwin", "linux") for arch in ("amd64", "arm64")}
    targets.add(("windows", "amd64"))
    lines = (folder / "checksums.txt").read_text().splitlines()
    if len(lines) != len(targets):
        raise ValueError("expected exactly five checksums")
    expected = set()
    for system, arch in sorted(targets):
        ext = "zip" if system == "windows" else "tar.gz"
        name = f"benmore_{version}_{system}_{arch}.{ext}"
        expected.add(name)
        archive = folder / name
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if not any(hmac.compare_digest(line, f"{digest}  {name}") for line in lines):
            raise ValueError(f"missing or incorrect checksum for {name}")
        inspect_binary(archive, revision, version, system, arch)
    if {p.name for p in folder.glob("*.zip")} | {p.name for p in folder.glob("*.tar.gz")} != expected:
        raise ValueError("unexpected release archives")
    print(f"Verified {len(targets)} archives for {tag} at {revision}")


if __name__ == "__main__":
    if sys.argv[1:] == ["select"]:
        result = select(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"])
        if result:
            print(f"run={result[0]}")
            print(f"artifact={result[1]}")
    elif len(sys.argv) == 4 and sys.argv[1] == "verify":
        verify(Path(sys.argv[2]), sys.argv[3])
    else:
        sys.exit("usage: release-archives.py select | verify DIR TAG")
