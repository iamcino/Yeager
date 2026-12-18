#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bring a machine's Yeager config to the Agent-CLI whitelist state.

Order (Cino 2026-12-15): add CommandCode, Muse Code and OpenCode to the
Yeager whitelist; default to observer mode when the engine is not being
tested.

The whitelist has two layers. The built-in layer (BUILTIN_AI_DOMAINS in
crates/levi/src/lib.rs) always passes those hosts through raw, in every
profile. This script owns the user layer: it merges the Agent-CLI domains
into `custom_excluded_domains` in the machine config so they stay excluded
even on builds predating the built-in entries, and it pins
`transport_profile` to `observe` only when the key is absent (a fresh
install must never self-enable an active engine profile). An explicit
user choice (auto/fast/hardened/observe) is never overwritten; use
`-Engine` to opt into engine testing explicitly.

Dry run is the default; `-Apply` writes. Before writing, the current
config is copied to `config.json.bak-<yyyymmdd>-agentwhitelist`. The merge
is idempotent: a second run changes nothing. Unknown keys are preserved;
values are never printed beyond the whitelisted domain names.

Usage:
  apply_agent_whitelist.py [-Config <path>] [-Apply] [-Engine <profile>]
Exit codes: 0 pass, 1 diverged expectation or failed step, 2 usage error.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Agent-CLI domains kept out of transport mutation. commandcode.ai and
# opencode.ai are registrable domains (any subdomain passes through);
# Muse Code (Meta) stays narrow: api.meta.ai + dev.meta.ai only, never
# broad meta.ai. anthropic.com / claude.ai are already built in; they are
# listed here so the user layer is complete on its own.
AGENT_DOMAINS = (
    "commandcode.ai",
    "opencode.ai",
    "api.meta.ai",
    "dev.meta.ai",
    "anthropic.com",
    "claude.ai",
)

ENGINE_PROFILES = ("auto", "fast", "hardened")


def default_config_path():
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "yeager" / "config.json"
    return Path.home() / "AppData" / "Local" / "yeager" / "config.json"


def merge_domains(existing, wanted=AGENT_DOMAINS):
    """Return (merged list, added list). Existing order/casing preserved."""
    present = {d.strip().lower() for d in existing if isinstance(d, str)}
    merged = list(existing)
    added = []
    for domain in wanted:
        if domain not in present:
            merged.append(domain)
            added.append(domain)
            present.add(domain)
    return merged, added


def plan(cfg, engine=None):
    """Return (changes, updated cfg). Pure: never mutates the input."""
    updated = dict(cfg)
    changes = []
    existing = cfg.get("custom_excluded_domains") or []
    if not isinstance(existing, list):
        existing = []
    merged, added = merge_domains(existing)
    if added:
        updated["custom_excluded_domains"] = merged
        changes.append("custom_excluded_domains += " + ", ".join(added))
    profile = cfg.get("transport_profile")
    if engine:
        if profile != engine:
            updated["transport_profile"] = engine
            changes.append("transport_profile: %r -> %r" % (profile, engine))
    elif not profile:
        # Absent key: the code default is Observe, but pin it explicitly so
        # the machine state matches the shipped default on any build.
        updated["transport_profile"] = "observe"
        changes.append("transport_profile: <absent> -> 'observe' (pinned)")
    return changes, updated


def load_config(path):
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError("cannot parse %s: %s" % (path, exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("config root is not an object: %s" % path)
    return data


def write_config(path, cfg, backup=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    if backup and path.is_file():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        backup_path = path.with_name(path.name + ".bak-%s-agentwhitelist" % stamp)
        backup_path.write_bytes(path.read_bytes())
    tmp = path.with_name(path.name + ".tmp-agentwhitelist")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(
        description="Merge Agent-CLI domains into the Yeager whitelist")
    parser.add_argument("-Config", "--config", default=None,
                        help="config path (default %%LOCALAPPDATA%%\\yeager\\config.json)")
    parser.add_argument("-Apply", "--apply", action="store_true",
                        help="write changes (default is dry run)")
    parser.add_argument("-Engine", "--engine", default=None,
                        choices=ENGINE_PROFILES,
                        help="explicitly opt into an engine profile for testing")
    args = parser.parse_args(argv)

    path = Path(args.config).resolve() if args.config else default_config_path()
    try:
        cfg = load_config(path)
        changes, updated = plan(cfg, engine=args.engine)
        print("config: %s" % path)
        if not changes:
            print("already in the desired state; nothing to change")
            return 0
        for change in changes:
            print("  %s" % change)
        if not args.apply:
            print("dry run; nothing written (pass -Apply to write)")
            return 0
        write_config(path, updated)
        # Re-read and verify the written state matches the plan.
        after = load_config(path)
        _, again = plan(after, engine=args.engine)
        if again != after:
            print("FAIL written config does not match the plan", file=sys.stderr)
            return 1
        print("applied; backup kept next to the config")
        return 0
    except ValueError as exc:
        print("FAIL %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
