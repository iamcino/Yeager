#!/usr/bin/env python3
"""Junk guard: no generated mass, scratch, or agent handoff files tracked.

Fails when a file in `git ls-files` matches one of the junk patterns
below. The pattern list is the whole policy, so the same script rolls
to every repository that adopts it (UDM, Yeager, EasyKey, cino-ui)
unchanged; a repository that keeps deliberate exceptions records them
in EXEMPT_PREFIXES with a reason.

Usage: junk-guard.py
Exit codes:
  0 - no tracked file matches a junk pattern
  1 - matches found; each is listed
  2 - git error
"""

import fnmatch
import subprocess
import sys
from pathlib import PurePosixPath

# One list, identical in every repository that runs this guard.
# A pattern ending in "/" matches any directory segment of that name
# (exact or glob, e.g. "*-artifacts" matches review-artifacts/);
# every other pattern is fnmatch'd against the file name.
JUNK_PATTERNS = [
    "*.log",
    "*-artifacts/",
    "dist/",
]

# Agent handoff material must never be tracked, at any depth and in
# any case (Windows checkouts are case-insensitive): agent config
# directories and note_for_agent* handoff notes. These are checked
# before EXEMPT_PREFIXES - no exemption applies to them.
AGENT_DIR_PATTERNS = [
    ".agents/",
    ".claude/",
]
AGENT_FILE_PATTERNS = [
    "note_for_agent*",
    "note_for_agents*",
]

# Root-level scratch notes are junk; product documentation lives in
# docs/. Matched only at the repository root (no directory part),
# case-insensitively.
ROOT_SCRATCH_PATTERNS = [
    "*-spec.md",
    "*-census.md",
    "*-notes.md",
    "*-scratch.md",
    "*-tmp.md",
]

# Paths exempt from JUNK_PATTERNS / ROOT_SCRATCH_PATTERNS: evidence the
# repository deliberately keeps. Keep this list as short as possible;
# every entry is a hole in the guard.
EXEMPT_PREFIXES = [
    # Transport timing investigation evidence, referenced by
    # docs/transport-flake/README.md (preserved run logs).
    "docs/transport-flake/",
]


def is_exempt(path):
    return any(path.startswith(prefix) for prefix in EXEMPT_PREFIXES)


def junk_reason(path):
    """The junk pattern that matches path, or None."""
    parts = PurePosixPath(path).parts
    name = parts[-1]
    lower_parts = [part.lower() for part in parts]
    lower_name = lower_parts[-1]
    for pattern in AGENT_DIR_PATTERNS:
        directory = pattern[:-1]
        if any(fnmatch.fnmatchcase(part, directory) for part in lower_parts[:-1]):
            return pattern
    for pattern in AGENT_FILE_PATTERNS:
        if fnmatch.fnmatchcase(lower_name, pattern):
            return pattern
    if is_exempt(path):
        return None
    for pattern in JUNK_PATTERNS:
        if pattern.endswith("/"):
            directory = pattern[:-1]
            if any(fnmatch.fnmatchcase(part, directory) for part in parts[:-1]):
                return pattern
        elif fnmatch.fnmatchcase(name, pattern):
            return pattern
    if len(parts) == 1:
        for pattern in ROOT_SCRATCH_PATTERNS:
            if fnmatch.fnmatchcase(lower_name, pattern):
                return "root-level " + pattern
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
        print("junk-guard: git ls-files failed")
        return 2
    junk = [(path, junk_reason(path)) for path in files]
    junk = [(path, why) for path, why in junk if why]
    if junk:
        print(f"junk-guard: {len(junk)} tracked file(s) match junk patterns")
        for path, why in junk:
            print(f"  {why:24} {path}")
        print("Remove them (git rm) or record an exemption in EXEMPT_PREFIXES.")
        return 1
    print(f"junk-guard: ok - {len(files)} tracked files, none match junk patterns")
    return 0


if __name__ == "__main__":
    sys.exit(main())
