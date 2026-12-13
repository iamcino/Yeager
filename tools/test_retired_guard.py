#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture suite for tools/retired_guard.py.

Negative cases: a retired tool path tracked again, a workflow reference,
a tool reference. Positive cases: a clean tools tree, changelog history
outside the scanned roots, and the guard's own files. Uses in-memory
fixtures; never touches the working tree.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import retired_guard


def run_scan(paths, contents):
    return retired_guard.scan(paths, lambda p: contents.get(p))


class RetiredGuardTests(unittest.TestCase):
    def test_clean_tree_passes(self):
        paths = ["tools/release_notes.py", ".github/workflows/ci.yml"]
        contents = {p: b"def extract(): pass\n" for p in paths}
        self.assertEqual(run_scan(paths, contents), [])

    def test_retired_tool_tracked_fails(self):
        path = "tools/" + retired_guard.RETIRED[0]
        findings = run_scan([path], {})
        self.assertEqual(len(findings), 1)
        self.assertIn("retired tool", findings[0][1])

    def test_every_retired_name_is_caught(self):
        for name in retired_guard.RETIRED:
            path = ".github/workflows/x.yml"
            findings = run_scan([path], {path: name.encode("ascii")})
            self.assertEqual(len(findings), 1, name)

    def test_workflow_reference_fails(self):
        path = ".github/workflows/release.yml"
        body = ("run: python tools/" + retired_guard.RETIRED[0]).encode("ascii")
        findings = run_scan([path], {path: body})
        self.assertEqual(len(findings), 1)
        self.assertIn("references retired tool", findings[0][1])

    def test_tool_reference_fails(self):
        path = "tools/helper.py"
        body = retired_guard.RETIRED[1].encode("ascii")
        findings = run_scan([path], {path: body})
        self.assertEqual(len(findings), 1)

    def test_changelog_history_allowed(self):
        path = "CHANGELOG.md"
        body = retired_guard.RETIRED[0].encode("ascii")
        self.assertEqual(run_scan([path], {path: body}), [])

    def test_guard_files_are_skipped(self):
        for path in retired_guard.SKIP_PATHS:
            body = retired_guard.RETIRED[0].encode("ascii")
            self.assertEqual(run_scan([path], {path: body}), [], path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
