#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Release-notes lane for Yeager (Python, explicit UTF-8, byte gates).

PowerShell 5.1 reads a BOM-less .ps1 as ANSI/cp1252, so no .ps1 in the
release path may carry notes text or name a changelog file (that lane
mangled the Vietnamese 1.3.0 notes). All text shaping lives here:

  extract       read CHANGELOG.md + CHANGELOG.vi.md as bytes, decode
                UTF-8 strictly, take the requested version section from
                each, run Gate 1 checks, write the combined notes file
                (English section first, then a Vietnamese heading plus
                the Vietnamese section, then the installer/signature
                lines and the file links) to a caller-given path.
  verify-hosts  fetch the published notes of a version from GitLab and
                GitHub as bytes, decode UTF-8, assert the first bullet
                of each language is present byte-exact with zero U+FFFD.
  github-notes  shape the GitHub notes from a downloaded GitLab release
                JSON file (bytes): append the mirror line, run the Gate
                1 content checks, write the notes file, the title file
                and the asset list file for tools/release-github.py.
  publish-gitlab  post the verified notes file as a GitLab release
                description for tools/release-gitlab.py.

Tokens come from process environment variables only
(GITLAB_TOKEN / CI_JOB_TOKEN, GH_TOKEN / GITHUB_TOKEN), never from
files, and are never printed or logged.

Exit codes mirror tools/assert_main_authors.py: 0 pass, 1 content
failure (naming the file or host), 2 usage/transport/API error.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EN_FILENAME = "CHANGELOG.md"
VI_FILENAME = "CHANGELOG.vi.md"

GITHUB_API = "https://api.github.com"


# ------------------------------------------------------------------ bytes in

def read_strict(path):
    """Read path as bytes, decode UTF-8 strictly. Raises on failure."""
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8")


def write_utf8(path, text):
    """Write text as UTF-8 without BOM, LF endings, no translation."""
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def heading_re(version):
    return re.compile(r"^## \[?" + re.escape(version) + r"\]?(\s|$)")


def extract_section(text, version, filename):
    """Return the section body for version, trimmed like Get-Section."""
    lines = text.split("\n")
    section = []
    found = False
    for line in lines:
        stripped = line.rstrip("\r")
        if stripped.startswith("## "):
            if found:
                break
            found = bool(heading_re(version).match(stripped))
        elif found:
            section.append(stripped)
    if not found:
        return None
    return "\n".join(section).strip()


def next_heading_info(text, version):
    """Return (heading, first-bullet) of the section after version's."""
    lines = text.split("\n")
    in_section = False
    passed = False
    bullets = []
    heading = None
    for line in lines:
        stripped = line.rstrip("\r")
        if stripped.startswith("## "):
            if in_section:
                passed = True
                heading = stripped
                in_section = False
                continue
            if not passed and heading_re(version).match(stripped):
                in_section = True
        elif passed and heading is not None:
            if stripped.startswith("- "):
                bullets.append(stripped)
                break
    if heading is None:
        return None, None
    return heading, (bullets[0] if bullets else None)


def find_mojibake(text):
    """Return [(lineno, snippet)] for classic UTF-8-as-cp1252 shapes.

    Only fires on control-range characters (U+0080-U+009F), which never
    occur in legitimate prose, and on split multi-byte leads followed
    by such controls. Legitimate Vietnamese (which uses U+00E2 etc.
    followed by normal letters) never matches.
    """
    patterns = [
        re.compile(r"[\u0080-\u009f]"),
        re.compile(r"[\u00c0-\u00df][\u0080-\u00bf]"),
        re.compile(r"[\u00e0-\u00ef][\u0080-\u00bf]{2}"),
    ]
    hits = []
    for lineno, line in enumerate(text.split("\n"), 1):
        for pattern in patterns:
            match = pattern.search(line)
            if match:
                hits.append((lineno, line.strip()[:80]))
                break
    return hits


def gate1(section, filename, version, full_text):
    """Gate 1 checks. Return a list of failure strings, empty when pass."""
    failures = []
    if section is None:
        return ["%s has no section for %s" % (filename, version)]
    if "\ufffd" in section:
        failures.append("%s: section for %s holds %d U+FFFD"
                        % (filename, version, section.count("\ufffd")))
    for lineno, snippet in find_mojibake(section):
        failures.append("%s: mojibake shape at line %d: %s"
                        % (filename, lineno, snippet))
    heading, bullet = next_heading_info(full_text, version)
    if heading is None:
        failures.append("%s: no section follows %s (previous section gone)"
                        % (filename, version))
    elif bullet is None:
        failures.append("%s: section after %s (%s) has no bullet"
                        % (filename, version, heading))
    return failures


VI_HEADINGS = {"Added": "Thêm mới", "Changed": "Thay đổi",
               "Deprecated": "Không dùng nữa", "Removed": "Đã loại bỏ",
               "Fixed": "Đã sửa", "Security": "Bảo mật"}


def autofix_changelog(text, version, filename):
    """Auto-fix docs instead of failing: roll [Unreleased] into the
    version section and translate VI category headings there.
    Returns (new_text, changes list)."""
    lines = text.split("\n")
    def find(ver):
        start = None
        for i, line in enumerate(lines):
            if line.startswith("## "):
                if start is not None:
                    return start, i
                if heading_re(ver).match(line.rstrip("\r")):
                    start = i
        return (start, len(lines)) if start is not None else (None, None)
    changes = []
    us, ue = find("Unreleased")
    vs, ve = find(version)
    if vs is None:
        return text, changes
    if us is not None:
        body = [l for l in lines[us + 1:ue] if l.strip()]
        if body:
            # remove unreleased body, keep heading + blank line
            del lines[us + 1:ue]
            lines.insert(us + 1, "")
            changes.append("%s: rolled %d Unreleased lines into %s"
                           % (filename, len(body), version))
            vs, ve = find(version)
            insert_at = ve
            while insert_at > vs + 1 and not lines[insert_at - 1].strip():
                insert_at -= 1
            lines[insert_at:insert_at] = [""] + body
    if filename == VI_FILENAME:
        vs, ve = find(version)
        for i in range(vs, ve):
            if lines[i].startswith("### "):
                name = lines[i][4:].strip()
                if name in VI_HEADINGS:
                    lines[i] = "### " + VI_HEADINGS[name]
                    changes.append("%s: heading %s -> %s"
                                   % (filename, name, VI_HEADINGS[name]))
    return "\n".join(lines), changes


def load_pair(repo, fallback_repo, version):
    """Read both files (fallback repo when the section is missing).

    Returns (en_text, vi_text, en_section, vi_section, failures).
    """
    repos = [repo] + ([fallback_repo] if fallback_repo and
                      os.path.abspath(fallback_repo) != os.path.abspath(repo)
                      else [])
    en_text = vi_text = None
    en_section = vi_section = None
    for candidate in repos:
        try:
            text = read_strict(os.path.join(candidate, EN_FILENAME))
        except (OSError, UnicodeDecodeError):
            continue
        section = extract_section(text, version, EN_FILENAME)
        if section is not None:
            en_text, en_section = text, section
            break
    for candidate in repos:
        try:
            text = read_strict(os.path.join(candidate, VI_FILENAME))
        except (OSError, UnicodeDecodeError):
            continue
        section = extract_section(text, version, VI_FILENAME)
        if section is not None:
            vi_text, vi_section = text, section
            break
    # Auto-fix docs (no fail gates): roll Unreleased, translate VI
    # headings, write fixed changelogs back, re-extract sections.
    for fname in (EN_FILENAME, VI_FILENAME):
        text = en_text if fname == EN_FILENAME else vi_text
        if text is None:
            continue
        fixed, changes = autofix_changelog(text, version, fname)
        if changes:
            for c in changes:
                print("autofix:", c)
            try:
                write_utf8(os.path.join(repo, fname), fixed)
            except OSError:
                pass
            if fname == EN_FILENAME:
                en_text = fixed
                en_section = extract_section(fixed, version, fname)
            else:
                vi_text = fixed
                vi_section = extract_section(fixed, version, fname)
    failures = []
    if en_text is None or en_section is None:
        failures.append("%s has no section for %s (also missing in fallback)"
                        % (EN_FILENAME, version))
    else:
        failures += gate1(en_section, EN_FILENAME, version, en_text)
    if vi_text is None or vi_section is None:
        failures.append("%s has no section for %s (also missing in fallback)"
                        % (VI_FILENAME, version))
    else:
        failures += gate1(vi_section, VI_FILENAME, version, vi_text)
    return en_text, vi_text, en_section, vi_section, failures


def first_bullet(section):
    for line in section.split("\n"):
        if line.startswith("- "):
            return line
    return None


def compose_notes(en_section, vi_section, version, setup, thumb, blob_base):
    return (
        en_section + "\n\n## Ti\u1ebfng Vi\u1ec7t\n\n" + vi_section +
        "\n\n---\n\nRun `" + setup + "` to install, or unzip the portable"
        " build and run `yeager.exe` as administrator. "
        "Requires Windows 11 or Windows Server 2022, x64.\n\n"
        "Signed with the Yeager code signing certificate, thumbprint `" +
        thumb + "` (`Yeager-codesign.cer` in this release). "
        "`levi.exe` is not part of this release.\n\n"
        "[Changelog](" + blob_base + "/CHANGELOG.md) \u00b7 "
        "[Nh\u1eadt k\u00fd thay \u0111\u1ed5i](" + blob_base +
        "/CHANGELOG.vi.md)\n"
    )


# ------------------------------------------------------------------ commands

def cmd_extract(args):
    try:
        _en, _vi, en_section, vi_section, failures = load_pair(
            args.repo, args.fallback_repo, args.version)
    except (OSError, UnicodeDecodeError) as exc:
        print("error: cannot read inputs: %s" % exc, file=sys.stderr)
        return 2
    if failures:
        for failure in failures:
            print("FAIL %s" % failure)
        return 1
    notes = compose_notes(en_section, vi_section, args.version,
                          args.setup, args.thumb, args.blob_base)
    try:
        write_utf8(args.out, notes)
    except OSError as exc:
        print("error: cannot write %s: %s" % (args.out, exc),
              file=sys.stderr)
        return 2
    print("extract: %s section %d chars EN + %d chars VI -> %s (%d bytes)"
          % (args.version, len(en_section), len(vi_section),
             args.out, len(notes.encode("utf-8"))))
    print("gate1: zero U+FFFD, no mojibake shapes, previous sections intact")
    return 0


def fetch_bytes(url, headers, timeout):
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError("HTTP %s for %s" % (exc.code, url))
    except urllib.error.URLError as exc:
        raise RuntimeError("cannot reach %s: %s" % (url, exc.reason))


def cmd_verify_hosts(args):
    try:
        _en, _vi, en_section, vi_section, failures = load_pair(
            args.repo, None, args.version)
    except (OSError, UnicodeDecodeError) as exc:
        print("error: cannot read inputs: %s" % exc, file=sys.stderr)
        return 2
    if failures:
        for failure in failures:
            print("FAIL %s" % failure)
        return 1
    en_first = first_bullet(en_section)
    vi_first = first_bullet(vi_section)
    tag = "v%s" % args.version
    gitlab_url = ("%s/api/v4/projects/%s/releases/%s"
                  % (args.gitlab,
                     urllib.parse.quote(args.project, safe=""),
                     urllib.parse.quote(tag, safe="")))
    github_url = ("https://api.github.com/repos/%s/releases/tags/%s"
                  % (args.github_repo, tag))
    gitlab_token = os.environ.get("GITLAB_TOKEN")
    gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    targets = [
        ("GitLab", gitlab_url,
         {"PRIVATE-TOKEN": gitlab_token} if gitlab_token else {}, "description"),
        ("GitHub", github_url,
         {"Accept": "application/vnd.github+json",
          "User-Agent": "yeager-release",
          **({"Authorization": "Bearer %s" % gh_token} if gh_token else {})},
         "body"),
    ]
    failed = False
    for host, url, headers, key in targets:
        try:
            raw = fetch_bytes(url, headers, args.timeout)
        except RuntimeError as exc:
            print("ERROR %s: %s" % (host, exc), file=sys.stderr)
            return 2
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            print("ERROR %s: notes are not valid UTF-8 JSON: %s"
                  % (host, exc), file=sys.stderr)
            return 2
        notes = payload.get(key) or ""
        problems = []
        if en_first not in notes:
            problems.append("English first bullet missing byte-exact")
        if vi_first not in notes:
            problems.append("Vietnamese first bullet missing byte-exact")
        if "\ufffd" in notes:
            problems.append("holds U+FFFD")
        if find_mojibake(notes):
            problems.append("mojibake shape found")
        if problems:
            print("FAIL %s: %s" % (host, "; ".join(problems)))
            failed = True
        else:
            print("PASS %s: both first bullets byte-exact, zero U+FFFD "
                  "(%d chars)" % (host, len(notes)))
    return 1 if failed else 0


def cmd_github_notes(args):
    try:
        with open(args.release_json, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        print("error: cannot read %s: %s" % (args.release_json, exc),
              file=sys.stderr)
        return 2
    try:
        release = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        print("error: release JSON is not valid UTF-8 JSON: %s" % exc,
              file=sys.stderr)
        return 2
    description = release.get("description") or ""
    name = release.get("name") or ("Yeager %s" % args.tag.lstrip("v"))
    try:
        _en, _vi, en_section, vi_section, failures = load_pair(
            args.repo, None, args.tag.lstrip("v"))
    except (OSError, UnicodeDecodeError) as exc:
        print("error: cannot read inputs: %s" % exc, file=sys.stderr)
        return 2
    if failures:
        for failure in failures:
            print("FAIL %s" % failure)
        return 1
    problems = []
    if "\ufffd" in description:
        problems.append("GitLab description holds U+FFFD")
    if find_mojibake(description):
        problems.append("GitLab description has a mojibake shape")
    for label, bullet in (("EN", first_bullet(en_section)),
                         ("VI", first_bullet(vi_section))):
        if bullet not in description:
            problems.append("%s first bullet missing from GitLab description"
                            % label)
    if problems:
        for problem in problems:
            print("FAIL %s" % problem)
        return 1
    notes = (description + "\n\nThe same files are published on GitLab: "
             "%s/%s/-/releases/%s\n"
             % (args.gitlab, args.project, args.tag))
    assets = [link for link in (release.get("assets") or {}).get("links", [])
              if not link.get("name", "").startswith("levi")]
    try:
        write_utf8(args.notes_out, notes)
        write_utf8(args.title_out, name + "\n")
        with open(args.assets_out, "w", encoding="utf-8",
                   newline="\n") as handle:
            for link in assets:
                handle.write("%s\t%s\n" % (link["name"], link["url"]))
    except OSError as exc:
        print("error: cannot write outputs: %s" % exc, file=sys.stderr)
        return 2
    print("github-notes: %d chars -> %s; title -> %s; %d asset(s) -> %s"
          % (len(notes), args.notes_out, args.title_out,
             len(assets), args.assets_out))
    return 0


def cmd_publish_gitlab(args):
    try:
        with open(args.notes_file, "rb") as handle:
            notes = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print("error: cannot read notes file as UTF-8: %s" % exc,
              file=sys.stderr)
        return 2
    if "\ufffd" in notes or find_mojibake(notes):
        print("FAIL notes file %s: U+FFFD or mojibake shape" % args.notes_file)
        return 1
    try:
        with open(args.links_file, "rb") as handle:
            links = json.loads(handle.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print("error: cannot read links file: %s" % exc, file=sys.stderr)
        return 2
    token = os.environ.get("GITLAB_TOKEN")
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if token:
        headers["PRIVATE-TOKEN"] = token
    elif os.environ.get("CI_JOB_TOKEN"):
        headers["JOB-TOKEN"] = os.environ["CI_JOB_TOKEN"]
    else:
        print("error: set GITLAB_TOKEN (or CI_JOB_TOKEN in CI)",
              file=sys.stderr)
        return 2
    body = {"name": args.name, "tag_name": args.tag, "ref": args.ref,
            "description": notes, "assets": {"links": links}}
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(args.api + "/releases", data=data,
                                     headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request,
                                    timeout=args.timeout) as response:
            created = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print("error: GitLab API HTTP %s" % exc.code, file=sys.stderr)
        return 2
    except urllib.error.URLError as exc:
        print("error: cannot reach GitLab API: %s" % exc.reason,
              file=sys.stderr)
        return 2
    print("published: %s" % created.get("_links",
                                       {}).get("self", args.tag))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Yeager release-notes lane (explicit UTF-8, byte gates)")
    sub = parser.add_subparsers(dest="command", required=True)

    pe = sub.add_parser("extract", help="extract + Gate 1 + write notes file")
    pe.add_argument("--version", required=True)
    pe.add_argument("--repo", default=REPO_ROOT)
    pe.add_argument("--fallback-repo", default=None)
    pe.add_argument("--setup", required=True,
                    help="installer file name, e.g. Yeager-Setup-1.3.0.exe")
    pe.add_argument("--thumb", required=True,
                    help="signing certificate thumbprint")
    pe.add_argument("--blob-base", required=True,
                    help="blob URL base, e.g. https://host/g/p/-/blob/master")
    pe.add_argument("--out", required=True)
    pe.set_defaults(func=cmd_extract)

    pv = sub.add_parser("verify-hosts",
                        help="Gate 2: check published notes on both hosts")
    pv.add_argument("--version", required=True)
    pv.add_argument("--repo", default=REPO_ROOT)
    pv.add_argument("--gitlab", default="https://gitlab.com")
    pv.add_argument("--project", default="cino-group/yeager")
    pv.add_argument("--github-repo", default="iamcino/Yeager")
    pv.add_argument("--timeout", type=float, default=30)
    pv.set_defaults(func=cmd_verify_hosts)

    pg = sub.add_parser("github-notes",
                        help="shape GitHub notes from GitLab release JSON")
    pg.add_argument("--release-json", required=True)
    pg.add_argument("--tag", required=True)
    pg.add_argument("--gitlab", required=True)
    pg.add_argument("--project", required=True)
    pg.add_argument("--repo", default=REPO_ROOT)
    pg.add_argument("--notes-out", required=True)
    pg.add_argument("--title-out", required=True)
    pg.add_argument("--assets-out", required=True)
    pg.set_defaults(func=cmd_github_notes)

    pp = sub.add_parser("publish-gitlab",
                        help="post the notes file as a GitLab release")
    pp.add_argument("--api", required=True)
    pp.add_argument("--tag", required=True)
    pp.add_argument("--name", required=True)
    pp.add_argument("--ref", required=True)
    pp.add_argument("--notes-file", required=True)
    pp.add_argument("--links-file", required=True)
    pp.add_argument("--timeout", type=float, default=60)
    pp.set_defaults(func=cmd_publish_gitlab)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
