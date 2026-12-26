#!/usr/bin/env python3
"""Runs the author guard on what a push would add to main or master.

Git's pre-push hook calls it and hands over one line per ref on stdin:
"LOCAL_REF LOCAL_SHA REMOTE_REF REMOTE_SHA". Other branches are left alone.
Exits like assert_main_authors.py: 1 for a foreign commit, 2 when the range
could not be checked. Both stop the push.
"""
import os
import subprocess
import sys

GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assert_main_authors.py")
MAIN = ("refs/heads/main", "refs/heads/master")


def is_zero(sha):
    return not sha.strip("0")


def check(line):
    fields = line.split()
    if len(fields) != 4:
        print(f"author guard: cannot read the pushed ref {line!r}", file=sys.stderr)
        return 2
    _, new, ref, old = fields
    if ref not in MAIN:
        return 0
    if is_zero(new):
        print(f"author guard: this push would delete {ref}", file=sys.stderr)
        return 2
    if is_zero(old):
        print(f"author guard: the remote has no {ref}, so there is no range to check. "
              "Run tools/assert_main_authors.py on the range you mean, then push with --no-verify.",
              file=sys.stderr)
        return 2
    code = subprocess.run([sys.executable, GUARD, f"{old}..{new}"]).returncode
    if code == 2:
        print("author guard: if the remote is ahead, fetch it and try again", file=sys.stderr)
    return code


def main():
    if sys.stdin.isatty():
        print("author guard: called by git's pre-push hook, not by hand", file=sys.stderr)
        return 2
    return max([check(line) for line in sys.stdin.read().splitlines() if line.strip()], default=0)


if __name__ == "__main__":
    sys.exit(main())
