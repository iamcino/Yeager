#!/usr/bin/env python3
"""Install the pre-push leak/junk guard hook (idempotent, worktree-aware).

Git never auto-installs hooks on clone, so run once per clone:
    python3 tools/install-pre-push-hook.py
CI is the enforcing backstop either way.
"""
import argparse, os, stat, subprocess, sys
from pathlib import Path
MARKER = "# LEAK-GUARD-PRE-PUSH-HOOK"
BODY = "#!/bin/sh\n" + MARKER + "\nset -eu\ncd \"$(git rev-parse --show-toplevel)\"\nexec sh .githooks/pre-push \"$@\"\n"
def install(repo, force=False):
    r = subprocess.run(["git", "-C", str(repo), "rev-parse", "--git-common-dir"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "not a git repository")
    common = Path(r.stdout.strip())
    if not common.is_absolute(): common = repo / common
    hook = common / "hooks" / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    if hook.exists():
        cur = hook.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        if cur == BODY: return "unchanged", hook
        if MARKER not in cur and not force:
            raise RuntimeError(f"existing unmanaged pre-push hook at {hook}; pass --force")
    hook.write_text(BODY, encoding="utf-8", newline="\n")
    if os.name != "nt":
        hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return "installed", hook
def main():
    p = argparse.ArgumentParser(); p.add_argument("--force", action="store_true")
    p.add_argument("--repo", default=".")
    a = p.parse_args()
    try:
        status, hook = install(Path(a.repo).resolve(), a.force)
    except RuntimeError as e:
        print(f"install-pre-push-hook: {e}", file=sys.stderr); return 1
    print(f"OK: pre-push hook {status} at {hook}"); return 0
if __name__ == "__main__":
    sys.exit(main())
