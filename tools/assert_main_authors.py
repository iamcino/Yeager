#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Author guard: every commit in a push range must be authored by Cino.

Cino rule (2026-12-07; identity set widened 2026-12-11): every commit
entering main/master is authored by the owner - Cino
<duongtheson@proton.me> (local lands) or iamcino <iamcino@yahoo.com>
(GitHub squash-merge). The committer must be an owner identity or the
GitHub web-flow committer of a squash-merge whose author is the owner;
a Cino committer never cures a foreign author. Bot/agent authors stay
banned. Exit 0 only when the range is clean
(an empty range prints its count and exits 0). Exit 1 names each
offending commit. Exit 2 on usage/git errors, never exit 0 on error.
Git output is captured as bytes and decoded UTF-8 explicitly.
"""
import subprocess
import sys

# Owner identity set (Cino ruling 2026-12-11): both of Cino's emails are
# the owner - duongtheson@proton.me (primary contact; local lands) and
# iamcino@yahoo.com (GitHub account email; GitHub squash-merge authors
# as "iamcino" <iamcino@yahoo.com>). Bot/agent authors stay banned.
OWNER_IDENTITIES = {
    ("Cino", "duongtheson@proton.me"),
    ("Cino", "iamcino@yahoo.com"),
    ("iamcino", "iamcino@yahoo.com"),
}
# Committer of a GitHub web squash-merge; acceptable only because the
# author check binds the commit to the owner first.
WEB_FLOW_COMMITTER = ("GitHub", "noreply@github.com")


def author_ok(name, email):
    return (name, email) in OWNER_IDENTITIES


def committer_ok(name, email):
    return (name, email) in OWNER_IDENTITIES or (name, email) == WEB_FLOW_COMMITTER

USAGE = "usage: assert_main_authors.py <old>..<new>"


def git_log(range_expr):
    proc = subprocess.run(
        ["git", "log", range_expr, "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x1e"],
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
        if len(parts) != 5:
            print("error: cannot parse git log output", file=sys.stderr)
            return 2
        commits.append(parts)
    offenders = [
        (sha, name, email, cname, cemail)
        for (sha, name, email, cname, cemail) in commits
        if not author_ok(name, email) or not committer_ok(cname, cemail)
    ]
    if offenders:
        for sha, name, email, cname, cemail in offenders:
            print("foreign author: %s by %s <%s> (committer %s <%s>)"
                  % (sha, name, email, cname, cemail))
        return 1
    print("clean: %d commit(s) in range %s, all owner-authored"
          % (len(commits), range_expr))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
