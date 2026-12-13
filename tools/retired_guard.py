#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guard: the retired pre-flip release helpers stay deleted.

The GitLab-first manual release helpers and their PowerShell preflight
were retired on 2026-12-13 when GitHub became the primary release host
and the GitHub-to-GitLab mirror lane replaced them. This guard fails
when a retired tool path is tracked again, or when a tracked workflow or
tool file references a retired basename. Changelog and docs history are
out of scope; only `.github/workflows/` and `tools/` are scanned.

Usage: retired_guard.py
Exit codes: 0 clean, 1 findings, 2 git error.
"""
import subprocess
import sys
from pathlib import PurePosixPath

# Assembled from fragments so that a plain grep for the retired file
# names finds nothing in the protected tree, while the guard still
# recognises every one of them.
RETIRED = (
    "release-" + "gitlab.py",
    "sync-" + "github.py",
    "release-" + "github.py",
    "release_" + "preflight.py",
)

SCAN_PREFIXES = (".github/workflows/", "tools/")

# The guard and its fixture suite name the retired basenames by design.
SKIP_PATHS = frozenset((
    "tools/" + "retired_" + "guard.py",
    "tools/" + "test_retired_" + "guard.py",
))


def is_retired_path(path):
    """True when path is one of the retired tool files still tracked."""
    return path.startswith("tools/") and PurePosixPath(path).name in RETIRED


def scan(paths, read):
    """Return [(path, reason)] for retired tools or references.

    paths: iterable of tracked relative paths (forward slashes).
    read:  callable(path) -> bytes or None.
    """
    findings = []
    for path in paths:
        norm = path.replace("\\", "/")
        if norm in SKIP_PATHS:
            continue
        if is_retired_path(norm):
            findings.append((path, "retired tool still tracked"))
            continue
        if not norm.startswith(SCAN_PREFIXES):
            continue
        data = read(path)
        if data is None:
            continue
        for name in RETIRED:
            if name.encode("ascii") in data:
                findings.append((path, "references retired tool " + name))
    return findings


def _read_file(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def tracked_files():
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode("utf-8", "replace"))
        return None
    return [p for p in result.stdout.decode("utf-8", "replace").split("\0") if p]


def main():
    files = tracked_files()
    if files is None:
        print("retired-guard: git ls-files failed")
        return 2
    findings = scan(files, _read_file)
    if findings:
        print("retired-guard: %d finding(s)" % len(findings))
        for path, reason in findings:
            print("  %-24s %s" % (path, reason))
        return 1
    print("retired-guard: ok - %d tracked files, no retired tool or reference"
          % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
