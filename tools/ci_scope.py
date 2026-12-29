#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Works out which checks a change needs, so CI runs those and no others.

    python3 tools/ci_scope.py BASE [HEAD]      # prints name=value lines for $GITHUB_OUTPUT
    python3 tools/ci_scope.py --all            # everything, for a run started by hand

  tests      flags for `cargo test`: the changed crates and those built on them
  dns        true: build the exe and let Windows resolve through it
  audit      true: the locked dependencies changed
  installer  true: what installs, updates or removes Yeager changed

A new version number alone needs none of them. A new library needs the crates
that have it in them: Cino-UI and Slint are the window's alone. Anything this file
does not know needs everything.
"""
import re
import subprocess
import sys

# Each crate, with the crates that compile it in (shots takes the app's window).
BUILT_ON = {
    "common": ["common", "erwin", "hange", "levi", "yeager"],
    "erwin": ["erwin", "yeager"],
    "hange": ["hange", "yeager"],
    "levi": ["levi", "yeager"],
    "app": ["yeager", "yeager-shots"],
    "shots": ["yeager-shots"],
}
# Changes here reach every crate, or this very machinery.
EVERYTHING = re.compile(r"(Cargo\.(toml|lock)|rust-toolchain\.toml|\.cargo/.*|crates/icu-segmenter-data/.*"
                        r"|tools/(trim_icu_data|ci_scope)\.py|\.github/workflows/ci\.yml)")
# Built into the program from outside its crate.
EMBEDDED = {"LICENSE": "app", "THIRD-PARTY-NOTICES.md": "app", "licenses/": "app", "assets/icons/": "app", "assets/classic/": "app", "assets/dns/": "app", "assets/links/": "app", "docs/signing/": "app", "assets/engine/": "levi"}
# Never compiled. The scripts in tools/ have their own tests, which always run.
INERT = re.compile(r"(.*\.md|docs/.*|assets/(screenshots|logo)/.*|tools/.*|build\.py"
                   r"|\.git(ignore|hooks/.*|lab-ci\.yml)|\.github/.*)")
# The parts of the app that have no say in how names are resolved.
NO_DNS = re.compile(r"crates/(app/(ui/.*|tests/.*|Cargo\.toml|build\.rs|src/(look|road|setup|shortcuts|license)\.rs)|levi/.*|shots/.*)|LICENSE|THIRD-PARTY-NOTICES\.md|licenses/.*|assets/.*")
# The crates that do the resolving, by package.
RESOLVES = {"common", "erwin", "hange"}
DNS_CHECK = "tools/check-windows-dns.ps1"
INSTALLER = re.compile(r"crates/app/src/(setup|shortcuts|signature|swap|updater)\.rs|tools/check-windows-setup\.ps1|\.github/workflows/installer-upgrade\.yml")


def without_version(path, text):
    """The file as it would be if every release had the same number."""
    if path == "Cargo.toml":
        text = re.sub(r'(?ms)(^\[workspace\.package\].*?^version = )"[^"]*"', r'\1""', text, count=1)
        # Which version of a library is asked for shows in Cargo.lock too.
        return re.sub(r'(?ms)^\[workspace\.dependencies\]$.*?(?=^\[|\Z)', lambda m: re.sub(r'(version = |^[\w-]+ = )"[^"]*"', r'\1""', m[0], flags=re.M), text)
    if path == "Cargo.lock":   # the workspace's own crates have no source
        return "[[package]]".join(part if "\nsource = " in part else re.sub(r'(?m)^version = "[^"]*"', "", part)
                                  for part in text.split("[[package]]"))
    return text


def contents(lock):
    """By crate of ours: every library that is compiled into it, as in Cargo.lock."""
    packages, names = {}, {}
    for part in lock.split("[[package]]")[1:]:
        name, version = (re.search(rf'(?m)^{key} = "([^"]*)"', part)[1] for key in ("name", "version"))
        listed = re.search(r"(?ms)^dependencies = \[(.*?)^\]", part)
        source = re.search(r'(?m)^(?:source|checksum) = .*(?:\n(?:source|checksum) = .*)?', part)
        packages[name, version] = (source and source[0], re.findall(r'"([^"]+)"', listed[1]) if listed else [])
        names.setdefault(name, []).append((name, version))
    found = {}
    for key, (source, _) in packages.items():
        if source:
            continue
        seen, todo = set(), [key]
        while todo:
            at = todo.pop()
            if at in seen:
                continue
            seen.add(at)
            for used in packages[at][1]:
                name, *version = used.split(" ")
                todo.append((name, version[0]) if version else names[name][0])
        found[key[0]] = {(name, version, packages[name, version][0]) for name, version in seen if packages[name, version][0]}
    return found


def touched(old, new):
    """Our crates that a change of Cargo.lock reaches."""
    before, after = contents(old), contents(new)
    return {name for name in after if after[name] != before.get(name)}


def scope(paths, locked=None):
    """`locked`: the crates a change of Cargo.lock reaches, all if unknown."""
    crates, everything, dns, installer = set(), False, False, False
    for path in paths:
        installer |= bool(INSTALLER.fullmatch(path))
        if path == "Cargo.lock" and locked is not None:
            continue
        if EVERYTHING.fullmatch(path):
            everything = True
            continue
        crate = next((c for place, c in EMBEDDED.items() if path.startswith(place)), None)
        m = re.match(r"crates/([^/]+)/", path)
        if m and m[1] in BUILT_ON:
            crate = m[1]
        if path == DNS_CHECK:
            dns = True
        elif crate:
            crates.add(crate)
            dns |= not NO_DNS.fullmatch(path)
        elif not INERT.fullmatch(path):
            everything = True
    if everything:
        tests = "--workspace"
    else:
        names = {name for c in crates for name in BUILT_ON[c]} | (locked or set())
        tests = " ".join(f"-p {name}" for name in sorted(names))
        dns |= bool(RESOLVES & (locked or set()))
    return {"tests": tests, "dns": everything or dns, "audit": "Cargo.lock" in paths, "installer": installer}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def changed(base, head):
    """Changed paths, both names of a moved file, without mere version numbers."""
    paths = [p for p in git("diff", "--name-only", "--no-renames", "-z", base, head).split("\0") if p]

    def same(path):
        if path not in ("Cargo.toml", "Cargo.lock"):
            return False
        try:
            old, new = (git("show", f"{rev}:{path}") for rev in (base, head))
        except subprocess.CalledProcessError:   # added or removed
            return False
        return without_version(path, old) == without_version(path, new)
    return [p for p in paths if not same(p)]


def between(base, head):
    paths = changed(base, head)
    locked = None
    if "Cargo.lock" in paths:
        try:
            known = {name for names in BUILT_ON.values() for name in names}
            locked = touched(git("show", f"{base}:Cargo.lock"), git("show", f"{head}:Cargo.lock"))
            # The trimmed copy of a crate is ours as well, and reaches everything.
            locked = locked if locked <= known else None
        except (subprocess.CalledProcessError, KeyError, TypeError):   # not a file as we know it
            locked = None
    return scope(paths, locked)


def main(args):
    if args == ["--all"]:
        found = {"tests": "--workspace", "dns": True, "audit": True, "installer": True}
    elif args == ["--none"]:
        found = {"tests": "", "dns": False, "audit": False, "installer": False}
    elif len(args) in (1, 2):
        found = between(args[0], args[1] if len(args) == 2 else "HEAD")
    else:
        sys.exit(__doc__)
    for name, value in found.items():
        print(f"{name}={str(value).lower() if isinstance(value, bool) else value}")


if __name__ == "__main__":
    main(sys.argv[1:])
