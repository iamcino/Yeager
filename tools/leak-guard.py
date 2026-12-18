#!/usr/bin/env python3
"""Leak guard: internal material must not enter this public repository.

Automatic backstop (CI on every push/PR + pre-push hook locally):
1. Root allowlist - new root file or top-level directory fails until
   deliberately allowlisted in the same change. Scratch notes,
   handoffs and evidence dumps have no root path to land on.
2. Banned paths anywhere - agent-tool directories (.agents/.claude/
   .codex/.cursor), agent notes, .env files, private-key/signing
   containers, even if force-added past .gitignore.
3. Content scan of every tracked file (binaries as latin-1, so image
   metadata text is covered; pixels are not) for private-key headers,
   token formats, private/CGNAT addresses, real user-account paths
   (placeholders stay legal), internal machine names and internal
   coordination commands.

Exceptions: CONTENT_EXEMPTIONS, one rule + one path prefix + reason.
Keep short: every entry is a hole.
Usage: leak-guard.py   Exit: 0 clean, 1 findings, 2 git error.
"""
import fnmatch, re, subprocess, sys
from pathlib import PurePosixPath

ROOT_FILES = {'.gitignore', 'Cargo.toml', 'CHANGELOG.vi.md', 'PRIVACY.md', 'README.md', '.gitlab-ci.yml', 'THIRD-PARTY-NOTICES.md', 'CHANGELOG.md', 'CONTRIBUTING.md', 'LICENSE', 'SECURITY.md', 'Cargo.lock', 'rust-toolchain.toml', 'build.py', 'DISCLAIMER.md', 'README.vi.md'}
TOP_DIRS = {'docs', 'crates', 'tools', 'assets', '.githooks', 'installer', '.github', 'licenses'}
BANNED_SEGMENTS = {".agents", ".claude", ".codex", ".cursor", ".signing"}
BANNED_NAMES = ["note_for_agent*", "*-census.md", "*-scratch.md", "*-handoff.md"]
SECRET_SUFFIXES = (".pfx", ".p12", ".pvk", ".pem", ".key", ".keystore", ".jks")
PLACEHOLDER_USERS = {"u","x","me","user","username","runner","public","default",
    "example","exampleuser","cino","test","temp","tmp","nguyen"}
# Public/well-known addresses that are product documentation, not hosts:
# Tailscale MagicDNS resolver and documentation gateway examples are
# handled by scoped exemptions where a repo needs them.
CONTENT_EXEMPTIONS = {('*', 'tools/leak-guard.py'): 'guard source names the patterns', ('*', 'tools/test-leak-guard.py'): 'negative cases embed samples', ('private-address', 'crates/'): 'network product: example LAN/DNS addresses in tests', ('private-address', 'tools/ip_guard.py'): 'guard source samples'}
RULES = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    # (?<![\d.]) / (?![\d./]) keep version strings (10.0.40219.1) and
    # CIDR ranges (100.64.0.0/10) legal; a bare host address still fires.
    ("private-address", re.compile(r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![\d./])")),
    ("internal-material", re.compile(r"\b(?:garen-pc|viktor-pc|shen-lxc|house-tools|orchd)\b|\bgw (?:post|heartbeat)\b|\borch run\b", re.IGNORECASE)),
]
USER_PATH = re.compile(r"(?:[A-Za-z]:\\Users\\|/home/|/Users/)([A-Za-z0-9_.-]+)")

def path_reason(path):
    parts = PurePosixPath(path).parts
    name = parts[-1]
    if any(p.lower() in BANNED_SEGMENTS for p in parts[:-1]):
        return "agent/internal directory must not be tracked"
    if any(fnmatch.fnmatchcase(name.lower(), p) for p in BANNED_NAMES):
        return "agent/scratch note must not be tracked"
    if len(parts) == 1 and name not in ROOT_FILES:
        return "root file not in allowlist (add deliberately or move it)"
    if len(parts) > 1 and parts[0] not in TOP_DIRS:
        return "top-level directory not in allowlist"
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return "environment file"
    if name.lower().endswith(SECRET_SUFFIXES):
        return "secret material file"
    return None

def exempt(rule, path):
    return any((r == "*" or r == rule) and path.startswith(p)
               for (r, p) in CONTENT_EXEMPTIONS)

def content_findings(path, text):
    findings = []
    for rule, pattern in RULES:
        if exempt(rule, path):
            continue
        m = pattern.search(text)
        if m:
            findings.append((rule, m.group(0)[:60]))
    if not exempt("user-path", path):
        for m in USER_PATH.finditer(text):
            if m.group(1).lower().split(".")[0] not in PLACEHOLDER_USERS:
                findings.append(("user-path", m.group(0)[:60])); break
    return findings

def tracked_files():
    r = subprocess.run(["git", "ls-files", "-z"], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, check=False)
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode("utf-8", "replace")); return None
    return [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]

def main():
    files = tracked_files()
    if files is None:
        print("leak-guard: git ls-files failed"); return 2
    problems = []
    for path in files:
        reason = path_reason(path)
        if reason:
            problems.append((path, reason)); continue
        try:
            text = pathlib_read(path)
        except OSError as exc:
            problems.append((path, f"unreadable: {exc}")); continue
        for rule, sample in content_findings(path, text):
            problems.append((path, f"{rule}: {sample}"))
    if problems:
        print(f"leak-guard: {len(problems)} finding(s)")
        for path, why in problems:
            print(f"  {why:40} {path}")
        print("Remove the material, or record a scoped exemption "
              "in CONTENT_EXEMPTIONS with a reason.")
        return 1
    print(f"leak-guard: ok - {len(files)} tracked files, no internal material")
    return 0

def pathlib_read(path):
    with open(path, "rb") as fh:
        return fh.read().decode("latin-1")

if __name__ == "__main__":
    sys.exit(main())
