#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Works out which checks a change needs, so CI runs those and no others.

    python3 tools/ci_scope.py BASE [HEAD]      # prints name=value lines for $GITHUB_OUTPUT
    python3 tools/ci_scope.py --all            # everything, for a run started by hand

  tests      flags for `cargo test`: the changed crates and those built on them
  dns        true: build the exe and let Windows resolve through it
  audit      true: the locked dependencies changed
  installer  true: the installer script changed

A new version number alone needs none of them. Anything this file does not know
needs everything.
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
EMBEDDED = {"LICENSE": "app", "assets/icons/": "app", "assets/dns/": "app", "assets/links/": "app", "assets/engine/": "levi"}
# Never compiled. The scripts in tools/ have their own tests, which always run.
INERT = re.compile(r"(.*\.md|docs/.*|licenses/.*|assets/(screenshots|logo)/.*|tools/.*|installer/.*|build\.py"
                   r"|\.git(ignore|hooks/.*|lab-ci\.yml)|\.github/.*)")
# The parts of the app that have no say in how names are resolved.
NO_DNS = re.compile(r"crates/(app/(ui/.*|tests/.*|src/(look|road|shortcuts|license)\.rs)|levi/.*|shots/.*)|LICENSE|assets/.*")
DNS_CHECK = "tools/check-windows-dns.ps1"
INSTALLER = re.compile(r"installer/.*|\.github/workflows/installer-upgrade\.yml")


def without_version(path, text):
    """The file as it would be if every release had the same number."""
    if path == "Cargo.toml":
        return re.sub(r'(?ms)(^\[workspace\.package\].*?^version = )"[^"]*"', r'\1""', text, count=1)
    if path == "Cargo.lock":   # the workspace's own crates have no source
        return "[[package]]".join(part if "\nsource = " in part else re.sub(r'(?m)^version = "[^"]*"', "", part)
                                  for part in text.split("[[package]]"))
    if path == "installer/setup.iss":
        return re.sub(r'(?m)(/DAppVersion=|#define AppVersion ")[0-9][^\s"]*', r"\1", text)
    return text


def scope(paths):
    crates, everything, dns, installer = set(), False, False, False
    for path in paths:
        installer |= bool(INSTALLER.fullmatch(path))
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
        tests = " ".join(f"-p {name}" for name in sorted({name for c in crates for name in BUILT_ON[c]}))
    return {"tests": tests, "dns": everything or dns, "audit": "Cargo.lock" in paths, "installer": installer}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def changed(base, head):
    """Changed paths, both names of a moved file, without mere version numbers."""
    paths = [p for p in git("diff", "--name-only", "--no-renames", "-z", base, head).split("\0") if p]

    def same(path):
        if path not in ("Cargo.toml", "Cargo.lock", "installer/setup.iss"):
            return False
        try:
            old, new = (git("show", f"{rev}:{path}") for rev in (base, head))
        except subprocess.CalledProcessError:   # added or removed
            return False
        return without_version(path, old) == without_version(path, new)
    return [p for p in paths if not same(p)]


def main(args):
    if args == ["--all"]:
        found = {"tests": "--workspace", "dns": True, "audit": True, "installer": True}
    elif args == ["--none"]:
        found = {"tests": "", "dns": False, "audit": False, "installer": False}
    elif len(args) in (1, 2):
        found = scope(changed(args[0], args[1] if len(args) == 2 else "HEAD"))
    else:
        sys.exit(__doc__)
    for name, value in found.items():
        print(f"{name}={str(value).lower() if isinstance(value, bool) else value}")


if __name__ == "__main__":
    main(sys.argv[1:])
