#!/usr/bin/env python3
"""Run a checked partition of the framework in the current directory.

    python3 -B scripts/ci_test_shard.py <index> <count>

The inventory comes from the compiled test binaries (go test -list), not a
source scan. Every partition computes the same inventory for a commit,
so the partitions together run every test
exactly once. A shard then checks that Go started and finished exactly the
tests it selected, so a regex mistake cannot quietly drop tests.

Failures are summarized from the -json stream: each failed test's own output,
then any package-level output (build errors, panics outside a test).
"""
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from contextlib import contextmanager
from hashlib import sha256

TARGET = re.compile(r"(?:Test|Example|Fuzz)\w*", re.UNICODE)
# Linux caps one argv string at 128 KiB (MAX_ARG_STRLEN).
MAX_PATTERN_BYTES = 120000


class ShardError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ShardError(message)


def parse_events(text):
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def inventory(rows):
    """(package, name) for every top-level target a -list run printed."""
    require(not any(row.get("Action") in ("fail", "build-fail") for row in rows), "test listing failed to build or run")
    targets = []
    for row in rows:
        if row.get("Action") != "output" or not row.get("Package") or row.get("Test"):
            continue
        for line in row.get("Output", "").splitlines():
            if TARGET.fullmatch(line):
                targets.append((row["Package"], line))
    require(targets, "the test inventory is empty")
    require(len(targets) == len(set(targets)), "the test inventory lists a test twice")
    return sorted(targets)


# With four runners, zero also builds and vets. Hashing put both heap
# measurements on zero and left one with the shortest test partition.
# Move about 55 seconds of work while leaving all other assignments stable.
FOUR_SHARD_MOVES = {"TestFlowParseCacheHeldHeapStaysUnderAppLimit": 1,
                    "TestTextIngestRefusesStructuresBuiltToHoldMemory": 1}


def selection(targets, index, count):
    # Go runs a single pattern across all packages. Equal names stay together.
    def shard(name):
        if count == 4 and name in FOUR_SHARD_MOVES:
            return FOUR_SHARD_MOVES[name]
        return int.from_bytes(sha256(name.encode()).digest()[:8], "big") % count
    return sorted((pkg, name) for pkg, name in targets if shard(name) == index)


def run_pattern(selected):
    names = sorted({name for _, name in selected})
    require(all(TARGET.fullmatch(name) for name in names), "invalid test name in the selection")
    # An empty shard must run nothing, never the default (everything).
    pattern = "^(" + "|".join(names) + ")$" if names else "^$"
    require(len(pattern.encode()) < MAX_PATTERN_BYTES,
            f"the shard's -run pattern is {len(pattern.encode())} bytes; raise the shard count in ci.yml")
    return pattern


def check_execution(rows, selected):
    """Problems with what ran: a selected test missing, repeated or extra."""
    top = [row for row in rows if row.get("Test") and "/" not in row["Test"]]
    starts = Counter((row["Package"], row["Test"]) for row in top if row.get("Action") == "run")
    ends = Counter((row["Package"], row["Test"]) for row in top if row.get("Action") in ("pass", "skip", "fail"))
    expected = Counter({tuple(target): 1 for target in selected})
    problems = []
    for label, seen in (("started", starts), ("finished", ends)):
        missing = sorted((expected - seen).elements())
        extra = sorted((seen - expected).elements())
        if missing:
            problems.append(f"{len(missing)} selected tests never {label}: " + ", ".join(n for _, n in missing[:20]))
        if extra:
            problems.append(f"{len(extra)} unselected or repeated tests {label}: " + ", ".join(n for _, n in extra[:20]))
    return problems


MARKER = re.compile(r"=== (?:RUN|PAUSE|CONT|NAME)\s")
# A crash can leave long output behind; the end of it names the cause.
UNFINISHED_TAIL_LINES = 200


def failure_report(rows):
    """Readable output for every failed test and failed package.

    A test binary that stops early (a panic in a goroutine, a fatal runtime
    error, os.Exit, a kill) fails its package without failing a test, and the
    -json stream files what it printed under whichever test was running. So
    for a failed package the output of every test that started and never
    finished is shown too; without it such a run reads "0 tests failed".
    """
    output = defaultdict(list)
    package_output = defaultdict(list)
    failed_tests = []
    failed_packages = []
    started = defaultdict(list)
    finished = set()
    for row in rows:
        action, package, test = row.get("Action"), row.get("Package") or row.get("ImportPath"), row.get("Test")
        if action in ("output", "build-output"):
            if test:
                output[(package, test.split("/")[0])].append(row.get("Output", ""))
            else:
                package_output[package].append(row.get("Output", ""))
        elif action == "run" and test and "/" not in test:
            started[package].append(test)
        elif action in ("pass", "skip") and test and "/" not in test:
            finished.add((package, test))
        elif action == "fail" and test and "/" not in test:
            failed_tests.append((package, test))
            finished.add((package, test))
        elif action in ("fail", "build-fail") and not test:
            failed_packages.append(package)
    lines = []
    for package, test in failed_tests:
        lines.append(f"--- FAIL {test} ({package})")
        lines.append("".join(output[(package, test)]).rstrip())
    for package in dict.fromkeys(failed_packages):
        unfinished = [t for t in dict.fromkeys(started[package]) if (package, t) not in finished]
        silent = 0
        for test in unfinished:
            said = [line for line in "".join(output[(package, test)]).splitlines() if line.strip() and not MARKER.match(line.strip())]
            if not said:
                silent += 1
                continue
            lines.append(f"--- never finished {test} ({package})")
            if len(said) > UNFINISHED_TAIL_LINES:
                lines.append(f"... {len(said) - UNFINISHED_TAIL_LINES} earlier lines left out")
            lines.extend(said[-UNFINISHED_TAIL_LINES:])
        if silent:
            lines.append(f"--- {silent} more tests of {package} started and never finished, without output")
        text = "".join(package_output[package]).rstrip()
        lines.append(f"--- package {package} failed")
        if text:
            lines.append(text)
    return failed_tests, lines


def slowest(rows, limit=10):
    times = [(row.get("Elapsed") or 0, row["Test"]) for row in rows
             if row.get("Test") and "/" not in row["Test"] and row.get("Action") in ("pass", "fail", "skip")]
    return sorted(times, reverse=True)[:limit]


def go(args, timeout):
    env = os.environ.copy()
    if sys.platform == "darwin":
        env["GOMAXPROCS"] = "2"
        env["GOFLAGS"] = (env.get("GOFLAGS", "") + " -p=1").strip()
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    return proc.returncode, proc.stdout, proc.stderr


@contextmanager
def local_slot(directory):
    """One local inventory or test run at a time across worktrees."""
    import fcntl
    path = os.path.join(directory, f"benmore-ci-test-{os.getuid()}.lock")
    # Keep the inode in place so a third caller cannot race an unlink.
    with os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ShardError("another local partition is running; use separate CI runners for parallel tests") from None
        yield


def main(argv, tags="sqlite_fts5", select=selection):
    require(len(argv) == 2 and all(a.isdigit() for a in argv), "usage: ci_test_shard.py <index> <count>")
    index, count = map(int, argv)
    require(count >= 1 and 0 <= index < count, f"invalid shard {index} of {count}")
    if sys.platform == "darwin":
        with local_slot("/private/tmp"):
            run_shard(index, count, tags, select)
    else:
        run_shard(index, count, tags, select)


def run_shard(index, count, tags, select):
    print(f"tags: {tags}", flush=True)
    rc, out, err = go(["go", "test", "-tags", tags, "-list", "^(Test|Example|Fuzz)", "-json", "./..."], 900)
    rows = parse_events(out)
    if rc != 0:
        _, lines = failure_report(rows)
        print("\n".join(lines + [err.rstrip()]))
        raise ShardError("listing the tests failed")
    targets = inventory(rows)
    selected = select(targets, index, count)
    print(f"shard {index} of {count}: {len(selected)} of {len(targets)} tests", flush=True)
    rc, out, err = go(["go", "test", "-count=1", "-timeout=20m", "-tags", tags, "-json",
                       "-run", run_pattern(selected), "./..."], 1500)
    rows = parse_events(out)
    failed, lines = failure_report(rows)
    problems = check_execution(rows, selected) if rc == 0 else []
    elapsed = {row["Package"]: row.get("Elapsed") for row in rows
               if row.get("Action") in ("pass", "fail") and not row.get("Test") and row.get("Package")}
    for package, seconds in sorted(elapsed.items()):
        print(f"{package}: {seconds}s")
    # The slowest tests decide how evenly the shards finish.
    for seconds, name in slowest(rows):
        print(f"  slow: {name} {seconds:.1f}s")
    if lines:
        print("\n".join(lines))
    if err.strip():
        print(err.rstrip())
    if rc != 0 or problems:
        for problem in problems:
            print("::error::" + problem)
        detail = f"{len(failed)} tests failed"
        if rc != 0 and not failed:
            detail = "no test failed, so the test binary stopped early or failed to build: see the output above"
        raise ShardError(f"go test exited {rc}; {detail}")
    print(f"shard {index} of {count}: all {len(selected)} selected tests ran and passed or skipped")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ShardError, subprocess.TimeoutExpired) as error:
        print(f"::error::{error}")
        sys.exit(1)
