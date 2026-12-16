#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Dependency refresh for the scheduled deps workflow. Stdlib only.

Cino rule (2026-12-16): every crate stays on its newest stable release and
every minor or patch release is picked up automatically, through one pull
request a day that the owner reviews. Semver-major releases are reported,
never applied, because they can change APIs.

Subcommands:
  channel   Print the Rust channel pinned in rust-toolchain.toml
            ("stable" when the repo has no toolchain file).
  apply     Move rust-toolchain.toml to the newest stable Rust, and raise
            every crates.io requirement in every tracked Cargo.toml to the
            newest semver-compatible release (exact `=x.y.z` pins stay exact).
            Writes what changed to --state as JSON. Run `cargo update`
            afterwards to refresh Cargo.lock.
  report    Write the pull request body (Markdown) from --state, the
            `cargo update` log and the semver-major / GitHub Actions report.
  --selftest  Run the built-in checks of the version logic (no network).

Network: index.crates.io (sparse index), static.rust-lang.org (channel
manifest) and `git ls-remote` against github.com for action tags.
Do not invoke this module from build.rs or from application runtime.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"
RUST_CHANNEL_URL = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
INDEX_URL = "https://index.crates.io/"
USER_AGENT = "deps-update (scheduled dependency refresh)"
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
CHANNEL_RE = re.compile(r'(?m)^(\s*channel\s*=\s*")([^"]+)(")')
USES_RE = re.compile(r'(?m)^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@\s]*)?@v(\d+)\s*$')


# ------------------------------------------------------------------ versions
def parse_version(text):
    """'1.2.3' -> (1, 2, 3); pre-releases and junk -> None."""
    text = text.split("+", 1)[0]
    if "-" in text:
        return None
    parts = text.split(".")
    if not 1 <= len(parts) <= 3 or not all(p.isdigit() for p in parts):
        return None
    nums = [int(p) for p in parts] + [0] * (3 - len(parts))
    return tuple(nums)


def parse_requirement(req):
    """Return (operator, base version tuple, precision) or None.

    Only single-comparator requirements are handled: "1", "0.17", "^1.2",
    "~1.2.3", "=1.19.1". Anything else (ranges, wildcards) is left alone.
    """
    req = req.strip()
    match = re.fullmatch(r"(\^|=|~)?\s*(\d+(?:\.\d+){0,2})", req)
    if not match:
        return None
    op = match.group(1) or ""
    base = parse_version(match.group(2))
    if base is None:
        return None
    return op, base, match.group(2).count(".") + 1


def compatible(base, candidate):
    """Cargo caret rule: may `candidate` satisfy ^base?"""
    if candidate < base:
        return False
    if base[0] > 0:
        return candidate[0] == base[0]
    if base[1] > 0:
        return candidate[:2] == base[:2]
    return candidate == base


def fmt(version):
    return ".".join(str(n) for n in version)


# ------------------------------------------------------------------ network
def http_get(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


_RELEASES = {}


def releases(name):
    """Stable, non-yanked versions of a crates.io crate, newest last."""
    if name not in _RELEASES:
        found = []
        for line in http_get(INDEX_URL + index_path(name)).splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            version = parse_version(entry["vers"])
            if version is not None and not entry.get("yanked"):
                found.append(version)
        _RELEASES[name] = sorted(set(found))
    return _RELEASES[name]


def latest_stable_rust():
    manifest = tomllib.loads(http_get(RUST_CHANNEL_URL))
    return manifest["pkg"]["rustc"]["version"].split()[0]


# ------------------------------------------------------------------ manifests
def tracked_manifests():
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "Cargo.toml", "*/Cargo.toml"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    ).stdout.decode("utf-8")
    return [ROOT / p for p in out.split("\0") if p]


def dependency_entries(manifest):
    """Yield (key, package name, requirement) for crates.io dependencies."""
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    tables = [data.get(kind, {}) for kind in DEP_TABLES]
    tables.append(data.get("workspace", {}).get("dependencies", {}))
    for target in data.get("target", {}).values():
        tables.extend(target.get(kind, {}) for kind in DEP_TABLES)
    for table in tables:
        for key, spec in table.items():
            if isinstance(spec, str):
                yield key, key, spec
            elif isinstance(spec, dict):
                if any(k in spec for k in ("path", "git", "workspace", "registry")):
                    continue
                if "version" in spec:
                    yield key, spec.get("package", key), spec["version"]


def replace_requirement(text, key, old, new):
    """Rewrite `key = "old"` / `key = { version = "old", ... }` lines."""
    pattern = re.compile(
        r'(?m)^(\s*' + re.escape(key) + r'\s*=\s*(?:\{[^\n]*?\bversion\s*=\s*)?")'
        + re.escape(old) + r'(")'
    )
    return pattern.subn(lambda m: m.group(1) + new + m.group(2), text)


def bump_manifests(exclude):
    changes = []
    majors = {}
    for manifest in tracked_manifests():
        text = manifest.read_text(encoding="utf-8")
        original = text
        rel = manifest.relative_to(ROOT).as_posix()
        for key, name, req in dependency_entries(manifest):
            parsed = parse_requirement(req)
            if parsed is None:
                continue
            op, base, _ = parsed
            versions = releases(name)
            if not versions:
                continue
            newest = versions[-1]
            if not compatible(base, newest):
                majors.setdefault(name, {"requirement": req, "latest": fmt(newest), "manifests": []})
                majors[name]["manifests"].append(rel)
            if name in exclude or op == "~":
                continue
            best = max((v for v in versions if compatible(base, v)), default=None)
            if best is None or best <= base:
                continue
            new_req = op + fmt(best)
            text, count = replace_requirement(text, key, req, new_req)
            if count:
                changes.append({"crate": name, "manifest": rel, "from": req, "to": new_req})
        if text != original:
            manifest.write_text(text, encoding="utf-8")
    return changes, majors


def bump_toolchain():
    if not TOOLCHAIN_FILE.exists():
        return None
    text = TOOLCHAIN_FILE.read_text(encoding="utf-8")
    match = CHANNEL_RE.search(text)
    if not match:
        return None
    current = match.group(2)
    newest = latest_stable_rust()
    cur_v, new_v = parse_version(current), parse_version(newest)
    if cur_v is None or new_v is None or new_v <= cur_v:
        return None
    TOOLCHAIN_FILE.write_text(CHANNEL_RE.sub(lambda m: m.group(1) + newest + m.group(3), text), encoding="utf-8")
    return {"from": current, "to": newest}


def outdated_actions():
    """GitHub Actions whose newest major tag is above the pinned @vN."""
    used = {}
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        for repo, major in USES_RE.findall(workflow.read_text(encoding="utf-8")):
            used.setdefault(repo, set()).add(int(major))
    report = []
    for repo, majors in sorted(used.items()):
        proc = subprocess.run(
            ["git", "ls-remote", "--tags", f"https://github.com/{repo}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        tags = re.findall(r"refs/tags/v(\d+)$", proc.stdout.decode("utf-8", "replace"), re.M)
        if not tags:
            continue
        newest = max(int(t) for t in tags)
        if newest > min(majors):
            report.append({"action": repo, "used": sorted(f"v{m}" for m in majors), "latest": f"v{newest}"})
    return report


# ------------------------------------------------------------------ commands
def cmd_channel(_args):
    if not TOOLCHAIN_FILE.exists():
        print("stable")
        return 0
    match = CHANNEL_RE.search(TOOLCHAIN_FILE.read_text(encoding="utf-8"))
    print(match.group(2) if match else "stable")
    return 0


def cmd_apply(args):
    toolchain = bump_toolchain()
    changes, majors = bump_manifests(set(args.exclude))
    state = {"toolchain": toolchain, "requirements": changes, "majors": majors, "actions": outdated_actions()}
    Path(args.state).write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(json.dumps(state, indent=2))
    return 0


def cmd_report(args):
    state = json.loads(Path(args.state).read_text(encoding="utf-8"))
    lock_lines = []
    if args.cargo_log and Path(args.cargo_log).exists():
        for line in Path(args.cargo_log).read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if re.match(r"(Updating|Adding|Removing|Downgrading) [A-Za-z0-9_-]+ v", line):
                lock_lines.append(line)
    out = ["Automatic daily refresh: newest stable Rust and newest semver-compatible crates.",
           "Cập nhật tự động hằng ngày: Rust stable mới nhất và crate mới nhất cùng phiên bản lớn.",
           "",
           "Merge with **Rebase and merge** so the commit keeps the Cino author (author guard).",
           "Gộp bằng **Rebase and merge** để commit giữ tác giả Cino (author guard).", ""]
    if state.get("toolchain"):
        t = state["toolchain"]
        out += ["### Rust toolchain", f"- `{t['from']}` -> `{t['to']}` (rust-toolchain.toml)", ""]
    if state.get("requirements"):
        out += ["### Cargo.toml requirements / Yêu cầu trong Cargo.toml"]
        out += [f"- `{c['crate']}` {c['from']} -> {c['to']} ({c['manifest']})" for c in state["requirements"]]
        out.append("")
    if lock_lines:
        out += [f"### Cargo.lock ({len(lock_lines)} changes / thay đổi)", "<details><summary>cargo update</summary>", "", "```"]
        out += lock_lines + ["```", "</details>", ""]
    if state.get("majors"):
        out += ["### Semver-major releases waiting for you / Bản lớn chờ bạn quyết (not applied / chưa áp dụng)"]
        for name, info in sorted(state["majors"].items()):
            files = ", ".join(sorted(set(info["manifests"])))
            out.append(f"- `{name}` {info['requirement']} -> {info['latest']} ({files})")
        out.append("")
    if state.get("actions"):
        out += ["### GitHub Actions with a newer major / Action có bản lớn mới",
                "The workflow token cannot edit workflow files; bump these by hand.",
                "Token của workflow không được sửa file workflow; các mục này cần nâng tay."]
        out += [f"- `{a['action']}` {', '.join(a['used'])} -> {a['latest']}" for a in state["actions"]]
        out.append("")
    Path(args.out).write_text("\n".join(out) + "\n", encoding="utf-8")
    return 0


def selftest():
    assert parse_version("1.19.1") == (1, 19, 1)
    assert parse_version("0.24.0-dev.3") is None
    assert parse_requirement("0.17") == ("", (0, 17, 0), 2)
    assert parse_requirement("=1.19.1") == ("=", (1, 19, 1), 3)
    assert parse_requirement(">=1, <2") is None
    assert compatible((1, 0, 0), (1, 54, 2))
    assert not compatible((0, 59, 0), (0, 101, 0))
    assert compatible((0, 59, 0), (0, 59, 3))
    assert not compatible((0, 0, 3), (0, 0, 4))
    assert not compatible((1, 19, 1), (1, 19, 0))
    assert index_path("ab") == "2/ab" and index_path("lru") == "3/l/lru"
    assert index_path("Slint") == "sl/in/slint"
    text = 'slint = "=1.19.1"\ncino-ui = { version = "=0.4.9", features = ["winit"] }\n'
    text, n = replace_requirement(text, "slint", "=1.19.1", "=1.19.2")
    assert n == 1 and 'slint = "=1.19.2"' in text
    text, n = replace_requirement(text, "cino-ui", "=0.4.9", "=0.4.10")
    assert n == 1 and 'version = "=0.4.10"' in text
    print("deps_update selftest: ok")
    return 0


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("channel").set_defaults(func=cmd_channel)
    p_apply = sub.add_parser("apply")
    p_apply.add_argument("--state", required=True)
    p_apply.add_argument("--exclude", action="append", default=[],
                         help="crate whose requirement stays as written (repeatable)")
    p_apply.set_defaults(func=cmd_apply)
    p_report = sub.add_parser("report")
    p_report.add_argument("--state", required=True)
    p_report.add_argument("--cargo-log")
    p_report.add_argument("--out", required=True)
    p_report.set_defaults(func=cmd_report)
    args = parser.parse_args(argv[1:])
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
