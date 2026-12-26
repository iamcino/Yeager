#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture suite for tools/assert_main_authors.py.

Builds throwaway git repositories under $env:TEMP and runs the guard
against them. Does not touch the working tree. Cases: clean range 0;
foreign author 1 naming SHA; right email with wrong name 1; merge
introducing foreign commits 1 naming them; bogus range 2; the pre-push
hook stops foreign commits on their way to master.
"""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "assert_main_authors.py")
HOOK = os.path.join(os.path.dirname(os.path.dirname(SCRIPT)), ".githooks", "pre-push")
CINO = ("Cino", "duongtheson@proton.me")


def git(cwd, *args, **env):
    full_env = dict(os.environ)
    full_env.update(env)
    proc = subprocess.run(["git", *args], cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=full_env)
    return proc


WEB_FLOW = ("GitHub", "noreply@github.com")


def commit_as(cwd, name, email, message, author=None):
    author = author or ("%s <%s>" % (name, email))
    proc = git(cwd, "-c", "user.name=%s" % name, "-c", "user.email=%s" % email,
               "-c", "commit.gpgsign=false", "commit", "--allow-empty",
               "--author=%s" % author, "-m", message)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    return proc


def make_repo():
    tmp = tempfile.mkdtemp(prefix="guard-fixture-")
    proc = git(tmp, "init", "-b", "master", "-q")
    assert proc.returncode == 0, proc.stderr
    commit_as(tmp, *CINO, "base")
    return tmp


def guard(cwd, range_expr):
    return subprocess.run([sys.executable, SCRIPT, range_expr], cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def sha_of(cwd, rev):
    proc = git(cwd, "rev-parse", rev)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.decode("utf-8").strip()


class TestAssertMainAuthors(unittest.TestCase):
    def test_clean_range_exits_0(self):
        repo = make_repo()
        commit_as(repo, *CINO, "second")
        proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"clean", proc.stdout)

    def test_foreign_author_exits_1_naming_sha(self):
        repo = make_repo()
        commit_as(repo, "Agent", "agent@example.com", "agent work")
        bad = sha_of(repo, "HEAD")
        proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(bad.encode("utf-8"), proc.stdout)

    def test_right_email_wrong_name_exits_1(self):
        repo = make_repo()
        commit_as(repo, "NotCino", CINO[1], "wrong name")
        proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(b"foreign author", proc.stdout)

    def test_merge_introducing_foreign_commits_exits_1(self):
        repo = make_repo()
        base = sha_of(repo, "HEAD")
        proc = git(repo, "checkout", "-b", "agent-branch", "-q")
        assert proc.returncode == 0, proc.stderr
        commit_as(repo, "Agent", "agent@example.com", "agent work")
        foreign = sha_of(repo, "HEAD")
        proc = git(repo, "checkout", "master", "-q")
        assert proc.returncode == 0, proc.stderr
        proc = git(repo, "-c", "user.name=%s" % CINO[0],
                   "-c", "user.email=%s" % CINO[1],
                   "-c", "commit.gpgsign=false",
                   "merge", "--no-ff", "agent-branch", "-m", "merge it")
        assert proc.returncode == 0, proc.stderr.decode("utf-8",
                                                       errors="replace")
        proc = guard(repo, "%s..HEAD" % base)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(foreign.encode("utf-8"), proc.stdout)

    def test_github_squash_shape_exits_0(self):
        repo = make_repo()
        commit_as(repo, "iamcino", "iamcino@yahoo.com", "web squash",
                  author="iamcino <iamcino@yahoo.com>")
        # committer is the fixture identity (iamcino/yahoo): owner set.
        proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_bot_author_exits_1_naming_sha(self):
        repo = make_repo()
        commit_as(repo, "github-actions[bot]",
                  "41898282+github-actions[bot]@users.noreply.github.com",
                  "bot commit")
        bad = sha_of(repo, "HEAD")
        proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(bad.encode("utf-8"), proc.stdout)

    def test_bogus_range_exits_2(self):
        repo = make_repo()
        proc = guard(repo, "bogus-old..bogus-new")
        self.assertEqual(proc.returncode, 2)
        for bad in ("not-a-range", "", "--max-count=0..", "--format=..", "HEAD~9..HEAD",
                    "..HEAD", "HEAD..", "..", "HEAD...HEAD"):
            with self.subTest(range=bad):
                self.assertEqual(guard(repo, bad).returncode, 2)

    def test_empty_range_exits_0(self):
        repo = make_repo()
        head = sha_of(repo, "HEAD")
        proc = guard(repo, "%s..%s" % (head, head))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"clean: 0 commit(s)", proc.stdout)

    def test_web_flow_committer_needs_the_owner_as_author(self):
        for author, code in [
            ("iamcino <iamcino@yahoo.com>", 0),
            ("Cino <%s>" % CINO[1], 0),
            ("Agent <agent@example.com>", 1),
            ("Cino <agent@example.com>", 1),
            ("app[bot] <1+app[bot]@users.noreply.github.com>", 1),
        ]:
            with self.subTest(author=author):
                repo = make_repo()
                commit_as(repo, *WEB_FLOW, "web merge", author=author)
                proc = guard(repo, "HEAD~1..HEAD")
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)

    def test_owner_committer_does_not_cure_a_foreign_author(self):
        repo = make_repo()
        commit_as(repo, *CINO, "carried over", author="Agent <agent@example.com>")
        self.assertEqual(guard(repo, "HEAD~1..HEAD").returncode, 1)

    def test_foreign_committer_exits_1(self):
        repo = make_repo()
        commit_as(repo, "Agent", "agent@example.com", "work", author="%s <%s>" % CINO)
        self.assertEqual(guard(repo, "HEAD~1..HEAD").returncode, 1)

    @unittest.skipIf(os.name == "nt", "the hook runs in git's own shell there")
    def test_pre_push_hook_guards_the_way_to_master(self):
        repo = make_repo()
        os.makedirs(os.path.join(repo, "tools"))
        for name in ("assert_main_authors.py", "junk-guard.py", "leak-guard.py"):
            source = SCRIPT if name == "assert_main_authors.py" else os.devnull
            with open(source, "rb") as src, open(os.path.join(repo, "tools", name), "wb") as dst:
                dst.write(src.read())
        commit_as(repo, *CINO, "clean")
        clean = sha_of(repo, "HEAD")
        commit_as(repo, "Agent", "agent@example.com", "foreign")
        base, foreign, none = sha_of(repo, "HEAD~2"), sha_of(repo, "HEAD"), "0" * 40
        for new, ref, old, passes in [
            (clean, "master", base, True),
            (foreign, "master", base, False),
            (foreign, "main", base, False),
            (clean, "master", none, False),
            (clean, "master", "1" * 40, False),
            (foreign, "topic", none, True),
            (none, "master", base, False),
            (none, "topic", base, True),
        ]:
            with self.subTest(new=new, ref=ref, old=old):
                proc = subprocess.run(
                    ["sh", HOOK, "origin", "url"], cwd=repo, capture_output=True,
                    input=("x y refs/heads/other z\nHEAD %s refs/heads/%s %s\n" % (new, ref, old)).encode())
                self.assertEqual(proc.returncode == 0, passes, proc.stdout + proc.stderr)

    def test_each_owner_email_exits_0(self):
        # Six-email ruling 2026-12-11: Cino under each of his six
        # emails (author and committer) passes the guard.
        for email in ["duongtheson@proton.me", "iamcino@yahoo.com", "dtson.us@gmail.com",
                     "bmt.cino@gmail.com", "techlab.cino@gmail.com",
                     "iamcino@live.com"]:
            with self.subTest(email=email):
                repo = make_repo()
                commit_as(repo, "Cino", email, "owner email leg")
                proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_owner_noreply_exits_0_and_others_exit_1(self):
        for name, email, code in [
            ("Cino", "3177672+iamcino@users.noreply.github.com", 0),
            ("iamcino", "3177672+iamcino@users.noreply.github.com", 0),
            ("Cino", "1+someone@users.noreply.github.com", 1),
            ("Cino", "iamcino@users.noreply.github.com", 1),
            ("Agent", "3177672+iamcino@users.noreply.github.com", 1),
        ]:
            with self.subTest(name=name, email=email):
                repo = make_repo()
                # A web rebase-merge: the author stays, GitHub's address commits.
                commit_as(repo, name, email, "web merge",
                          author="%s <%s>" % (CINO if code == 0 else (name, email)))
                proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
                # A web squash-merge: the address is the author too.
                commit_as(repo, name, email, "web squash")
                proc = guard(repo, "%s..HEAD" % sha_of(repo, "HEAD~1"))
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
