#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Preflight scan for the release lane.

Every tools/*.ps1 must be ASCII-only with zero references to the
changelog file names: release text is shaped only by
tools/release_notes.py (explicit UTF-8, byte gates), never by a
PowerShell 5.1 script (a BOM-less .ps1 is read as ANSI/cp1252, which
mangled the Vietnamese 1.3.0 notes). The release scripts invoke this
scan first and stop on a hit.

Exit 0 when clean, 1 naming each hit file, 2 on usage errors.
"""
import os
import re
import sys

PS_DIR = os.path.dirname(os.path.abspath(__file__))
CHANGELOG_RE = re.compile(rb"changelog", re.IGNORECASE)


def scan_file(path):
    """Return a list of hit descriptions, empty when clean."""
    with open(path, "rb") as handle:
        raw = handle.read()
    hits = []
    non_ascii = sum(1 for byte in raw if byte > 127)
    if non_ascii:
        hits.append("%d non-ASCII byte(s)" % non_ascii)
    refs = len(CHANGELOG_RE.findall(raw))
    if refs:
        hits.append("%d changelog reference(s)" % refs)
    return hits


def scan_dir(root):
    """Walk root for *.ps1 files. Return [(relpath, [reasons])]."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".ps1"):
                continue
            path = os.path.join(dirpath, name)
            reasons = scan_file(path)
            if reasons:
                found.append((os.path.relpath(path, root), reasons))
    return found


def main(argv):
    if len(argv) > 2 or (len(argv) == 2 and argv[1] in ("-h", "--help")):
        print("usage: release_preflight.py [tools-dir]", file=sys.stderr)
        return 2
    root = os.path.abspath(argv[1]) if len(argv) == 2 else PS_DIR
    if not os.path.isdir(root):
        print("error: not a directory: %s" % root, file=sys.stderr)
        return 2
    hits = scan_dir(root)
    if hits:
        for relpath, reasons in hits:
            print("HIT %s: %s" % (relpath, "; ".join(reasons)))
        return 1
    count = sum(1 for _d, _s, files in os.walk(root)
                for _f in files if _f.endswith(".ps1"))
    print("clean: %d ps1 file(s) under %s, ASCII-only, zero changelog references"
          % (count, root))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
