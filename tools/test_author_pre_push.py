#!/usr/bin/env python3
"""Tests of tools/author_pre_push.py, on throwaway repositories."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent
CINO = ("Cino", "duongtheson@proton.me")
AGENT = ("Agent", "agent@example.com")
WEB = ("GitHub", "noreply@github.com")


class Repo:
    """A throwaway repository, away from the settings of this computer."""

    def __init__(self, folder):
        self.folder = folder
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "-b", "main")
        self.base = self.commit(CINO)

    def git(self, *args, **env):
        return subprocess.run(["git", *args], cwd=self.folder, env={**self.env, **env},
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, author, committer=None, command=("commit", "-q", "--allow-empty", "-m", "x")):
        committer = committer or author
        self.git(*command, GIT_AUTHOR_NAME=author[0], GIT_AUTHOR_EMAIL=author[1],
                 GIT_COMMITTER_NAME=committer[0], GIT_COMMITTER_EMAIL=committer[1])
        return self.git("rev-parse", "HEAD")

    def run(self, script, *args, stdin=""):
        proc = subprocess.run([sys.executable, str(TOOLS / script), *args], cwd=self.folder, env=self.env,
                              input=stdin, capture_output=True, text=True)
        return proc.returncode, proc.stdout + proc.stderr


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.repo = Repo(folder.name)

    def push(self, new, old, ref="refs/heads/main"):
        return self.repo.run("author_pre_push.py", stdin=f"refs/heads/x {new} {ref} {old}\n")

    def test_clean_push(self):
        code, out = self.push(self.repo.commit(CINO), self.repo.base)
        self.assertEqual(code, 0, out)
        self.assertIn("1 commit(s)", out)

    def test_foreign_commit(self):
        foreign = self.repo.commit(AGENT)
        new = self.repo.commit(CINO)
        for ref in ("refs/heads/main", "refs/heads/master"):
            code, out = self.push(new, self.repo.base, ref)
            self.assertEqual(code, 1, out)
            self.assertIn(foreign, out)

    def test_main_among_other_refs(self):
        new = self.repo.commit(AGENT)
        lines = "".join(f"x {new} {ref} {self.repo.base}\n" for ref in ("refs/heads/main", "refs/heads/work"))
        self.assertEqual(self.repo.run("author_pre_push.py", stdin=lines)[0], 1)

    def test_other_branches_are_left_alone(self):
        code, out = self.push(self.repo.commit(AGENT), self.repo.base, "refs/heads/work")
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(self.repo.run("author_pre_push.py"), (0, ""))

    def test_what_cannot_be_checked(self):
        zero = "0" * 40
        for new, old in ((self.repo.base, zero), (zero, self.repo.base), (self.repo.base, "1" * 40)):
            with self.subTest(new=new, old=old):
                self.assertEqual(self.push(new, old)[0], 2)
        self.assertEqual(self.repo.run("author_pre_push.py", stdin="nonsense\n")[0], 2)


if __name__ == "__main__":
    unittest.main()
