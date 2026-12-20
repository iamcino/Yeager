#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Release-asset lane for Yeager: the stable installer permalink.

Every release ships the versioned installer `Yeager-Setup-<version>.exe`
and, beside it, the same signed bytes under one stable name,
`yeager-setup.exe`, so a download link never rots:

  https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe

  check-dist  pre-publish gate on a dist directory: the shipped asset set
              is present and the two installer files are byte-identical,
              so a permalink can never be published from an unsigned or a
              stale build.
  check-host  post-publish gate on the published GitHub release: the live
              asset list carries `yeager-setup.exe` beside
              `Yeager-Setup-<version>.exe` and the two API digests match.
              A release whose asset list is missing the stable name fails
              here - that is the case this lane exists to catch.

Both commands take the required names from the version, never from a
caller-supplied list, so a workflow edit that drops the permalink cannot
also drop the rule that demands it.

Tokens come from process environment variables only (GH_TOKEN /
GITHUB_TOKEN), never from files, and are never printed or logged.

Exit codes mirror tools/release_notes.py: 0 pass, 1 asset failure (naming
the file), 2 usage/transport/API error.
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GITHUB_API = "https://api.github.com"

# The stable installer name. Lowercase, exactly, because it is a URL path.
STABLE_SETUP = "yeager-setup.exe"
BARE_EXE = "yeager.exe"
SUMS = "SHA256SUMS.txt"
CHUNK = 1024 * 1024


def versioned_setup(version):
    """The versioned installer name for a release version."""
    return "Yeager-Setup-%s.exe" % version


def portable_zip(version):
    """The portable zip name for a release version."""
    return "Yeager-%s-portable-x64.zip" % version


def required_names(version):
    """Names every published release must carry, versioned installer first."""
    return (versioned_setup(version), STABLE_SETUP, BARE_EXE,
            portable_zip(version), SUMS)


def normalize_digest(value):
    """'sha256:AB cd ' -> 'abcd' (lowercase hex); empty/None -> None."""
    if not value:
        return None
    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    text = text.replace(" ", "")
    return text or None


def sha256_file(path):
    """SHA-256 hex of a file, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def check_assets(assets, version):
    """Check a release asset set. Returns (failures, notes).

    assets: iterable of mappings with at least `name`, plus optional
            `digest` and `size` (the shape of a GitHub release asset).
    A missing permalink is always a failure; the permalink must also carry
    the same bytes as the versioned installer, judged by digest and, when
    no digest is available, by size.
    """
    by_name = {}
    for asset in assets:
        name = (asset.get("name") or "").strip()
        if name:
            by_name[name] = asset
    failures = []
    notes = []
    for name in required_names(version):
        if name in by_name:
            continue
        by_lower = {n.lower(): n for n in by_name}
        if name.lower() in by_lower:
            failures.append(
                "asset list has no exact name %s; found %s instead "
                "(asset names are URL paths and must match case exactly)"
                % (name, by_lower[name.lower()]))
        else:
            failures.append("asset list is missing %s" % name)
    setup = versioned_setup(version)
    if setup in by_name and STABLE_SETUP in by_name:
        versioned = normalize_digest(by_name[setup].get("digest"))
        stable = normalize_digest(by_name[STABLE_SETUP].get("digest"))
        if versioned and stable:
            if versioned != stable:
                failures.append(
                    "%s is sha256:%s but %s is sha256:%s; the permalink must "
                    "be the same bytes as the versioned installer"
                    % (STABLE_SETUP, stable, setup, versioned))
        else:
            size_a = by_name[setup].get("size")
            size_b = by_name[STABLE_SETUP].get("size")
            if size_a is not None and size_b is not None:
                if str(size_a) != str(size_b):
                    failures.append(
                        "%s is %s bytes but %s is %s bytes; no digest was "
                        "available to compare and the sizes differ"
                        % (STABLE_SETUP, size_b, setup, size_a))
                else:
                    notes.append("no digest on the installer assets; "
                                 "compared byte size only (%s bytes)" % size_a)
            else:
                notes.append("no digest or size on the installer assets; "
                             "checked names only")
    return failures, notes


def report(failures, notes, heading):
    """Print the verdict lines. Returns 1 when failures, else 0."""
    for note in notes:
        print("NOTE %s: %s" % (heading, note))
    if failures:
        for failure in failures:
            print("FAIL %s: %s" % (heading, failure))
        return 1
    return 0


# ------------------------------------------------------------------ commands

def cmd_check_dist(args):
    version = args.version
    dist = args.dist
    if not os.path.isdir(dist):
        print("ERROR check-dist: %s is not a directory" % dist,
              file=sys.stderr)
        return 2
    assets = []
    for entry in sorted(os.listdir(dist)):
        path = os.path.join(dist, entry)
        if not os.path.isfile(path):
            continue
        try:
            digest = sha256_file(path)
        except OSError as exc:
            print("ERROR check-dist: cannot read %s: %s" % (path, exc),
                  file=sys.stderr)
            return 2
        assets.append({"name": entry, "digest": digest,
                       "size": os.path.getsize(path)})
    failures, notes = check_assets(assets, version)
    permalink = next((a for a in assets if a["name"] == STABLE_SETUP), None)
    if report(failures, notes, "check-dist"):
        return 1
    print("PASS check-dist: %d file(s); %s and %s are the same bytes "
          "(sha256 %s)"
          % (len(assets), STABLE_SETUP, versioned_setup(version),
             permalink["digest"]))
    return 0


def fetch_release(github_repo, tag, api, token, timeout):
    """Return the GitHub release JSON for a tag, or raise RuntimeError."""
    url = "%s/repos/%s/releases/tags/%s" % (
        api.rstrip("/"), github_repo.strip("/"), urllib.parse.quote(tag, safe=""))
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "yeager-release",
               **({"Authorization": "Bearer %s" % token} if token else {})}
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError("HTTP %s for %s" % (exc.code, url))
    except urllib.error.URLError as exc:
        raise RuntimeError("cannot reach %s: %s" % (url, exc.reason))
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("release JSON for %s is not valid UTF-8 JSON: %s"
                           % (tag, exc))


def cmd_check_host(args):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        release = fetch_release(args.github_repo, args.tag, args.api, token,
                                args.timeout)
    except RuntimeError as exc:
        print("ERROR check-host: %s" % exc, file=sys.stderr)
        return 2
    assets = release.get("assets") or []
    failures, notes = check_assets(assets, args.version)
    if report(failures, notes, "check-host"):
        return 1
    print("PASS check-host: %s carries %d asset(s); %s present beside %s"
          % (release.get("tag_name") or args.tag, len(assets), STABLE_SETUP,
             versioned_setup(args.version)))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Yeager release-asset lane (stable installer permalink)")
    sub = parser.add_subparsers(dest="command", required=True)

    pd = sub.add_parser("check-dist",
                        help="pre-publish gate on a dist directory")
    pd.add_argument("--dist", required=True)
    pd.add_argument("--version", required=True)
    pd.set_defaults(func=cmd_check_dist)

    ph = sub.add_parser("check-host",
                        help="post-publish gate on the live release asset list")
    ph.add_argument("--tag", required=True, help="release tag, e.g. v1.7.0")
    ph.add_argument("--version", required=True, help="version without the v, e.g. 1.7.0")
    ph.add_argument("--github-repo", default="iamcino/Yeager")
    ph.add_argument("--api", default=GITHUB_API)
    ph.add_argument("--timeout", type=float, default=30)
    ph.set_defaults(func=cmd_check_host)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
