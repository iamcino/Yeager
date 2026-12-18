#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture suite for tools/apply_agent_whitelist.py.

Positive cases: merge into an empty list, merge preserves existing
entries, second run is a no-op, absent profile is pinned to observe.
Negative case (the spec contract): engine mode must never self-enable -
an absent key never becomes auto/fast/hardened, and an explicit user
choice is never overwritten without -Engine.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_agent_whitelist as tool


class MergeTests(unittest.TestCase):
    def test_empty_list_gains_all_agent_domains(self):
        _merged, added = tool.merge_domains([])
        self.assertEqual(added, list(tool.AGENT_DOMAINS))

    def test_existing_entries_preserved_and_not_duplicated(self):
        merged, added = tool.merge_domains(["commandcode.ai", "example.org"])
        self.assertNotIn("commandcode.ai", added)
        self.assertEqual(merged[:2], ["commandcode.ai", "example.org"])
        self.assertEqual(len(merged), len(set(m.lower() for m in merged)))

    def test_case_insensitive_presence(self):
        _merged, added = tool.merge_domains(["CommandCode.AI"])
        self.assertNotIn("commandcode.ai", added)


class PlanTests(unittest.TestCase):
    def test_absent_profile_pinned_to_observe_never_engine(self):
        changes, updated = tool.plan({})
        self.assertEqual(updated["transport_profile"], "observe")
        self.assertNotIn(updated["transport_profile"], tool.ENGINE_PROFILES)
        self.assertTrue(any("transport_profile" in c for c in changes))

    def test_null_profile_pinned_to_observe(self):
        _changes, updated = tool.plan({"transport_profile": None})
        self.assertEqual(updated["transport_profile"], "observe")

    def test_explicit_observe_left_alone(self):
        changes, updated = tool.plan(
            {"transport_profile": "observe",
             "custom_excluded_domains": list(tool.AGENT_DOMAINS)})
        self.assertEqual(changes, [])
        self.assertEqual(updated["transport_profile"], "observe")

    def test_explicit_engine_choice_never_overwritten(self):
        # The negative case: no silent engine enable, no silent change at all.
        for profile in tool.ENGINE_PROFILES:
            cfg = {"transport_profile": profile,
                   "custom_excluded_domains": list(tool.AGENT_DOMAINS)}
            changes, updated = tool.plan(cfg)
            self.assertEqual(changes, [], profile)
            self.assertEqual(updated["transport_profile"], profile)

    def test_engine_only_via_explicit_opt_in(self):
        _changes, updated = tool.plan({"transport_profile": "observe"},
                                      engine="fast")
        self.assertEqual(updated["transport_profile"], "fast")

    def test_plan_is_pure_and_idempotent(self):
        cfg = {}
        _changes, once = tool.plan(cfg)
        self.assertEqual(cfg, {})
        changes2, twice = tool.plan(once)
        self.assertEqual(changes2, [])
        self.assertEqual(once, twice)


class WriteTests(unittest.TestCase):
    def test_apply_writes_backup_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "yeager" / "config.json"
            path.parent.mkdir(parents=True)
            path.write_text('{"scope": "all"}\n', encoding="utf-8")
            cfg = tool.load_config(path)
            _changes, updated = tool.plan(cfg)
            tool.write_config(path, updated)
            after = tool.load_config(path)
            self.assertEqual(after["transport_profile"], "observe")
            self.assertEqual(after["scope"], "all")
            for domain in tool.AGENT_DOMAINS:
                self.assertIn(domain, after["custom_excluded_domains"])
            backups = list(path.parent.glob("config.json.bak-*-agentwhitelist"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"),
                             '{"scope": "all"}\n')

    def test_missing_file_loads_as_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(tool.load_config(Path(tmp) / "nope.json"), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
