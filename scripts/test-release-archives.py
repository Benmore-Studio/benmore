#!/usr/bin/env python3
"""Offline controls for archive selection and the handoff to the signer."""
import hashlib
import io
import tarfile
import zipfile
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("archives", Path(__file__).with_name("release-archives.py"))
archives = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archives)


class ArchiveTests(unittest.TestCase):
    def test_only_a_successful_main_push_can_supply_archives(self):
        sha, repo = "a"*40, "org/project"
        run = dict(id=42, path=".github/workflows/ci.yml", run_attempt=1, status="completed", conclusion="success",
                   event="push", head_branch="main", head_sha=sha, repository=dict(id=7, full_name=repo),
                   head_repository=dict(full_name=repo))
        origin = dict(id=42, head_sha=sha, head_branch="main", repository_id=7, head_repository_id=7)
        item = dict(name="framework-"+sha, expired=False, workflow_run=origin, id=11, digest="sha256:"+"b"*64)

        def select(build, items):
            def read(path):
                if path.endswith("/runs/42/artifacts"):
                    return {"artifacts": items}
                self.assertIn("/workflows/ci.yml/runs?event=push&branch=main&head_sha="+sha, path)
                return {"workflow_runs": [build]}
            return archives.select(repo, sha, read)

        self.assertEqual(select(run, [item]), (42, 11))
        for key, value in dict(event="pull_request", path="another.yml", run_attempt=2, head_branch="topic",
                               head_sha="c"*40, conclusion="failure", head_repository=dict(full_name="fork")).items():
            self.assertIsNone(select(dict(run, **{key: value}), [item]))
        for items in ([], [dict(item, expired=True)], [dict(item, name="other")]):
            self.assertIsNone(select(run, items))
        for items in ([item, item], [dict(item, digest="")],
                      [dict(item, workflow_run=dict(origin, head_repository_id=8))]):
            with self.assertRaises(ValueError):
                select(run, items)

    def test_archive_members_match_source(self):
        for system in ("windows", "linux"):
            executable = "benmore.exe" if system == "windows" else "benmore"
            good = {"README.md": b"documentation", executable: b"program"}
            for files in (good, {**good, "extra.txt": b"unreviewed"},
                          {**good, "README.md": b"changed"}, {executable: b"program"}):
                with self.subTest(system=system, names=list(files)), tempfile.TemporaryDirectory() as tmp:
                    archive, binary = Path(tmp) / "archive", Path(tmp) / "binary"
                    if system == "windows":
                        with zipfile.ZipFile(archive, "w") as bundle:
                            for name, data in files.items():
                                bundle.writestr(name, data)
                    else:
                        with tarfile.open(archive, "w:gz") as bundle:
                            for name, data in files.items():
                                member = tarfile.TarInfo(name)
                                member.size = len(data)
                                bundle.addfile(member, io.BytesIO(data))
                    expected = {"README.md": good["README.md"]}
                    if files == good:
                        archives.copy_verified_binary(archive, binary, system, expected)
                        self.assertEqual(binary.read_bytes(), b"program")
                    else:
                        with self.assertRaises(ValueError):
                            archives.copy_verified_binary(archive, binary, system, expected)

    def test_require_every_checksum_and_inspect_the_windows_zip(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(archives, "inspect_binary") as inspect:
            folder = Path(tmp)
            tag = "v" + next(line.split('"')[1] for line in Path("main.go").read_text().splitlines()
                             if line.startswith("var version = "))
            lines = []
            for target in ("linux_amd64.tar.gz", "linux_arm64.tar.gz", "darwin_amd64.tar.gz",
                           "darwin_arm64.tar.gz", "windows_amd64.zip"):
                path = folder / f"benmore_{tag[1:]}_{target}"
                path.write_bytes(target.encode())
                lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
            sums = folder / "checksums.txt"
            sums.write_text("\n".join(lines))
            archives.verify(folder, tag)
            self.assertEqual(inspect.call_count, 5)
            self.assertEqual(inspect.call_args.args[-2:], ("windows", "amd64"))
            with self.assertRaises(ValueError):
                archives.verify(folder, tag + "0")
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "checksum"):
                archives.verify(folder, tag)
            sums.write_text("\n".join(lines[:-1] + [lines[0]]))
            with self.assertRaisesRegex(ValueError, "checksum"):
                archives.verify(folder, tag)


if __name__ == "__main__":
    unittest.main()
