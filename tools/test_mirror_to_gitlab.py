#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Integration fixture suite for tools/mirror-to-gitlab.py.

Builds throwaway bare "GitHub" and "GitLab" repositories under a temp
directory, so the fast-forward push, the tag push and the never-force
divergence refusal run through the real script and real git. Asset
parity is exercised separately on the live lane; these cases use
-NoAssets.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "mirror-to-gitlab.py")
CINO = ("Cino", "duongtheson@proton.me")


def git(cwd, *args):
    env = dict(os.environ)
    result = subprocess.run(["git", *args], cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env)
    return result


def commit(cwd, message):
    result = git(cwd, "-c", "user.name=%s" % CINO[0],
                 "-c", "user.email=%s" % CINO[1], "-c", "commit.gpgsign=false",
                 "commit", "--allow-empty", "-m", message)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")


def rev(cwd, ref="master"):
    result = git(cwd, "rev-parse", ref)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    return result.stdout.decode("utf-8").strip()


class MirrorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mirror-fixture-")
        self.tmp = Path(self._tmp.name)
        self.github = str(self.tmp / "github.git")
        self.gitlab = str(self.tmp / "gitlab.git")
        for bare in (self.github, self.gitlab):
            subprocess.run(["git", "init", "--bare", "--initial-branch=master", bare],
                           check=True, stdout=subprocess.DEVNULL)
        self.work = self.tmp / "seed"
        self.work.mkdir()
        subprocess.run(["git", "init", "-b", "master", "-q", str(self.work)], check=True)
        commit(self.work, "base")
        git(self.work, "remote", "add", "github", self.github)
        git(self.work, "remote", "add", "gitlab", self.gitlab)
        for remote in ("github", "gitlab"):
            self.assertEqual(git(self.work, "push", remote, "master").returncode, 0)

    def tearDown(self):
        self._tmp.cleanup()

    def mirror(self, push=False):
        args = [sys.executable, SCRIPT, "-Repo", str(self.work),
                "-GitHub", self.github, "-GitLab", self.gitlab, "-NoAssets"]
        if push:
            args.append("-Push")
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_dry_run_plans_but_pushes_nothing(self):
        base = rev(self.work)
        commit(self.work, "advance")
        self.assertEqual(git(self.work, "push", "github", "master").returncode, 0)
        head = rev(self.work)
        result = self.mirror(push=False)
        out = result.stdout.decode("utf-8", "replace")
        self.assertEqual(result.returncode, 0, out + result.stderr.decode("utf-8", "replace"))
        self.assertIn("fast-forward", out)
        self.assertEqual(rev(self.gitlab), base)
        self.assertEqual(rev(self.github), head)

    def test_push_fast_forwards_both_tips_equal(self):
        commit(self.work, "advance")
        self.assertEqual(git(self.work, "push", "github", "master").returncode, 0)
        head = rev(self.work)
        result = self.mirror(push=True)
        out = result.stdout.decode("utf-8", "replace")
        self.assertEqual(result.returncode, 0, out + result.stderr.decode("utf-8", "replace"))
        self.assertIn("both tips equal", out)
        self.assertEqual(rev(self.github), head)
        self.assertEqual(rev(self.gitlab), head)

    def test_gitlab_ahead_fails_loud_and_never_forces(self):
        commit(self.work, "gitlab only")
        self.assertEqual(git(self.work, "push", "gitlab", "master").returncode, 0)
        ahead = rev(self.work)
        result = self.mirror(push=True)
        err = result.stderr.decode("utf-8", "replace")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GitLab master", err)
        self.assertEqual(rev(self.gitlab), ahead)

    def test_missing_tag_is_pushed(self):
        commit(self.work, "release")
        self.assertEqual(git(self.work, "push", "github", "master").returncode, 0)
        self.assertEqual(git(self.work, "tag", "v9.9.9").returncode, 0)
        self.assertEqual(git(self.work, "push", "github", "v9.9.9").returncode, 0)
        head = rev(self.work)
        result = self.mirror(push=True)
        out = result.stdout.decode("utf-8", "replace")
        self.assertEqual(result.returncode, 0, out + result.stderr.decode("utf-8", "replace"))
        lab_tag = subprocess.run(["git", "-C", self.gitlab, "rev-parse", "refs/tags/v9.9.9"],
                                 stdout=subprocess.PIPE)
        self.assertEqual(lab_tag.stdout.decode("utf-8").strip(), head)

    def test_diverging_tag_fails_loud(self):
        base = rev(self.work)
        commit(self.work, "one")
        git(self.work, "tag", "v9.9.8")
        self.assertEqual(git(self.work, "push", "github", "master", "v9.9.8").returncode, 0)
        self.assertEqual(git(self.work, "push", "gitlab", "master").returncode, 0)
        commit(self.work, "two")
        git(self.work, "tag", "-f", "v9.9.8")
        self.assertEqual(git(self.work, "push", "--force", "gitlab",
                             "refs/tags/v9.9.8").returncode, 0)
        result = self.mirror(push=True)
        err = result.stderr.decode("utf-8", "replace")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different commits", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
