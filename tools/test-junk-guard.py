#!/usr/bin/env python3
"""Fixture suite for tools/junk-guard.py.

Negative cases: agent handoff directories and notes at any depth and
in any case, root-level scratch notes of every suffix, and the
pre-existing junk patterns. Positive cases: product docs (including
scratch-shaped names under docs/), ordinary sources, and the exempt
evidence prefix for non-agent junk. In-memory only; never touches
the working tree.
"""
import importlib.util
import os
import unittest

_spec = importlib.util.spec_from_file_location(
    "junk_guard",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "junk-guard.py"),
)
junk_guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(junk_guard)


class JunkGuardTests(unittest.TestCase):
    def assertJunk(self, path):
        self.assertIsNotNone(junk_guard.junk_reason(path), path)

    def assertClean(self, path):
        self.assertIsNone(junk_guard.junk_reason(path), path)

    def test_agent_dirs_refused_at_any_depth(self):
        for path in [
            ".agents/notes.md",
            "crates/app/.agents/state.json",
            ".claude/settings.json",
            "docs/.claude/commands/x.md",
            ".AGENTS/notes.md",
            "Crates/.Claude/settings.json",
        ]:
            self.assertJunk(path)

    def test_agent_notes_refused_anywhere(self):
        for path in [
            "note_for_agent.md",
            "note_for_agents.md",
            "docs/note_for_agent.txt",
            "crates/app/note_for_agents-2.md",
            "NOTE_FOR_AGENT.MD",
            "docs/Note_For_Agents.md",
        ]:
            self.assertJunk(path)

    def test_agent_material_not_exempt(self):
        # EXEMPT_PREFIXES covers preserved evidence logs, never agent
        # handoff material, even under an exempt prefix.
        self.assertJunk("docs/transport-flake/.agents/x.md")
        self.assertJunk("docs/transport-flake/note_for_agent.md")

    def test_root_scratch_notes_refused(self):
        for path in [
            "feature-spec.md",
            "leak-census.md",
            "release-notes.md",
            "ui-scratch.md",
            "probe-tmp.md",
            "FEATURE-SPEC.MD",
            "Leak-Census.Md",
            "Release-NOTES.md",
            "UI-Scratch.MD",
            "Probe-TMP.md",
        ]:
            self.assertJunk(path)

    def test_existing_junk_still_refused(self):
        for path in [
            "build.log",
            "crates/app/run.log",
            "review-artifacts/frame.png",
            "dist/yeager.zip",
            "crates/app/dist/yeager.zip",
        ]:
            self.assertJunk(path)

    def test_clean_paths_pass(self):
        for path in [
            "README.md",
            "CHANGELOG.md",
            "docs/DESIGN.md",
            "docs/feature-spec.md",
            "docs/release-notes.md",
            "crates/app/src/main.rs",
            "crates/levi/CLI.md",
            ".github/workflows/ci.yml",
            "tools/junk-guard.py",
            "tools/test-junk-guard.py",
            "note_for_humans.md",
            "agents.md",
        ]:
            self.assertClean(path)

    def test_exempt_evidence_log_passes(self):
        self.assertClean("docs/transport-flake/run.log")


if __name__ == "__main__":
    unittest.main(verbosity=2)
