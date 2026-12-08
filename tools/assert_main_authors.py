#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Author guard: every commit in a push range must be authored by Cino.

Cino rule (2026-12-07): every commit entering main/master is authored by
Cino <duongtheson@proton.me>. Committer is NOT checked: a Cino committer
does not cure a foreign author. Exit 0 only when the range is clean
(an empty range prints its count and exits 0). Exit 1 names each
offending commit. Exit 2 on usage/git errors, never exit 0 on error.
Git output is captured as bytes and decoded UTF-8 explicitly.
"""
import subprocess
import sys

EXPECTED_NAME = "Cino"
EXPECTED_EMAIL = "duongtheson@proton.me"

USAGE = "usage: assert_main_authors.py <old>..<new>"


def git_log(range_expr):
    proc = subprocess.run(
        ["git", "log", range_expr, "--format=%H%x00%an%x00%ae%x1e"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main(argv):
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print(USAGE, file=sys.stderr)
        return 2
    range_expr = argv[1]
    if ".." not in range_expr:
        print("error: range must look like <old>..<new>", file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    try:
        code, out, err = git_log(range_expr)
    except OSError as exc:
        print("error: cannot run git: %s" % exc, file=sys.stderr)
        return 2
    if code != 0:
        sys.stderr.write(err.decode("utf-8", errors="replace"))
        print("error: git log failed for range %s" % range_expr, file=sys.stderr)
        return 2
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError as exc:
        print("error: git output is not valid UTF-8: %s" % exc, file=sys.stderr)
        return 2
    commits = []
    for record in text.split("\x1e"):
        record = record.strip()
        if not record:
            continue
        parts = record.split("\x00")
        if len(parts) != 3:
            print("error: cannot parse git log output", file=sys.stderr)
            return 2
        commits.append(parts)
    offenders = [
        (sha, name, email)
        for (sha, name, email) in commits
        if name != EXPECTED_NAME or email != EXPECTED_EMAIL
    ]
    if offenders:
        for sha, name, email in offenders:
            print("foreign author: %s by %s <%s>" % (sha, name, email))
        return 1
    print("clean: %d commit(s) in range %s, all authored by %s <%s>"
          % (len(commits), range_expr, EXPECTED_NAME, EXPECTED_EMAIL))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
