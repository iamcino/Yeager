#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture: the daily deps PR must arm auto-merge, gated by required checks.

Negative case first: the pre-2026-12-20 workflow text ("No auto-merge", no
gh pr merge call) must FAIL this check - that shape is exactly why PR79 sat
open with green CI until a human merged it.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def check(text):
    problems = []
    if "No auto-merge" in text:
        problems.append("workflow still declares No auto-merge")
    if 'gh pr merge "$pr" --auto --rebase' not in text:
        problems.append("workflow never arms auto-merge (gh pr merge --auto --rebase)")
    # The merge must be the owner's: one by an app's token carries the bot's name.
    identity = text.find('"$(gh api user --jq .login)" != iamcino')
    if not 0 <= identity < text.find('gh pr merge "$pr"'):
        problems.append("workflow merges without checking that the token is iamcino's")
    return problems


def main():
    old = "# guard passes. No auto-merge.\n          gh pr create --base master\n"
    if not check(old):
        print("FAIL negative case: old workflow shape passed the check")
        return 1
    text = (ROOT / ".github/workflows/deps.yml").read_text(encoding="utf-8")
    problems = check(text)
    if problems:
        for p in problems:
            print("FAIL", p)
        return 1
    print("PASS deps auto-merge fixture (negative case rejected, live workflow armed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
