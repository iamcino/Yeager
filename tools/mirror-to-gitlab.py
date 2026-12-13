#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Mirror GitHub (primary) to GitLab (mirror leg), never by force.

After a merge or a release on GitHub this lane brings the GitLab mirror
to the same state:

  * `master` fast-forwards to the GitHub tip. If GitLab has commits the
    GitHub tip lacks, or the two histories are unrelated, the lane fails
    loud and pushes nothing (no force, ever).
  * every `v*` tag on GitHub exists on GitLab at the same object. A tag
    that points elsewhere fails loud; missing tags are pushed.
  * the distributed release assets of every GitHub release exist on the
    GitLab release with the same SHA-256. Missing assets are uploaded;
    a differing asset fails loud and is never overwritten. The
    GitHub-only `virustotal-*.json` reference report is not a shipped
    artifact and is skipped.

Idempotent: a second run against an equal pair changes nothing.
Dry run is the default; `-Push` performs the fast-forward push and the
mirror uploads. Secrets (GitLab token, GitHub token) are never printed.

Usage:
  mirror-to-gitlab.py [-Repo <dir>] [-GitHub <remote>] [-GitLab <remote>]
                      [-GitHubRepo <owner/repo>] [-GitLabProject <group/project>]
                      [-GitLabUrl <url>] [-Push] [-NoAssets] [-AllReleases]
                      [-Tag <vX.Y.Z>]
Exit codes: 0 pass, 1 divergence or failed step, 2 usage/transport error.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REFERENCE_PREFIXES = ("virustotal-", "levi")
SCRATCH = "refs/yeager-mirror/"


class MirrorError(RuntimeError):
    pass


def run_git(repo, args, check=True):
    result = subprocess.run(
        ["git.exe" if os.name == "nt" else "git", "-C", str(repo), *map(str, args)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    out = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
    if check and result.returncode != 0:
        raise MirrorError("git %s failed:\n%s" % (" ".join(map(str, args)), out))
    return result.returncode, out


def ls_remote(repo, remote, pattern):
    """Return {ref: sha} for refs matching pattern, peeled entries removed."""
    _rc, out = run_git(repo, ["ls-remote", remote, pattern])
    refs = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        sha, ref = re.split(r"\s+", line.strip(), maxsplit=1)
        if ref.endswith("^{}"):
            continue
        refs[ref] = sha
    return refs


def fetch_tip(repo, remote, ref, scratch):
    run_git(repo, ["fetch", "--no-tags", remote, "+%s:%s" % (ref, scratch)])


def is_ancestor(repo, ancestor, descendant):
    rc, _out = run_git(repo, ["merge-base", "--is-ancestor", ancestor, descendant],
                       check=False)
    return rc == 0


def version_key(tag):
    text = re.sub(r"^v", "", tag)
    text = re.sub(r"-.*$", "", text)
    parts = []
    for piece in text.split("."):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def read_token():
    token = os.environ.get("GITLAB_TOKEN")
    if token:
        return token
    path = Path(os.environ.get("LOCALAPPDATA", "")) / "Yeager-signing" / "gitlab-token.clixml"
    if path.is_file():
        sys.path.insert(0, str(Path(__file__).resolve().parent / "signing"))
        import common
        return common.read_password(path)
    return None


def gl_request(method, url, token, data=None, content_type=None, accept=None):
    headers = {}
    if token:
        headers["PRIVATE-TOKEN"] = token
    if content_type:
        headers["Content-Type"] = content_type
    if accept:
        headers["Accept"] = accept
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise MirrorError("GitLab API HTTP %s for %s" % (exc.code, url))
    except urllib.error.URLError as exc:
        raise MirrorError("cannot reach GitLab: %s" % exc.reason)
    return json.loads(raw.decode("utf-8")) if raw else None


def download_bytes(url, token=None):
    headers = {"User-Agent": "yeager-mirror"}
    if token:
        headers["PRIVATE-TOKEN"] = token
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=300) as response:
        return response.read()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def gh_releases(github_repo):
    """Return GitHub releases (tag, name, body, assets) via the gh CLI."""
    result = subprocess.run(
        ["gh", "api", "--paginate", "--jq", ".[]",
         "repos/%s/releases?per_page=100" % github_repo],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise MirrorError("gh api releases failed: "
                          + result.stderr.decode("utf-8", "replace").strip())
    releases = []
    for line in result.stdout.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            releases.append(json.loads(line))
        except ValueError as exc:
            raise MirrorError("gh api returned invalid JSON: %s" % exc)
    return releases


def gh_download(github_repo, tag, name, dest_dir):
    dest = Path(dest_dir) / name
    result = subprocess.run(
        ["gh", "release", "download", tag, "--repo", github_repo,
         "--pattern", name, "--dir", str(dest_dir), "--clobber"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode != 0 or not dest.is_file():
        raise MirrorError("gh release download %s/%s failed: %s"
                          % (tag, name, result.stderr.decode("utf-8", "replace").strip()))
    return dest.read_bytes()


def distributed_assets(release):
    assets = []
    for asset in release.get("assets") or []:
        name = asset.get("name", "")
        if name.lower().startswith(REFERENCE_PREFIXES):
            continue
        assets.append(asset)
    return assets


def direct_path(name):
    if re.fullmatch(r"Yeager-Setup-.+\.exe", name):
        return "/Yeager-Setup.exe"
    if re.fullmatch(r"Yeager-.+-portable-x64\.zip", name):
        return "/Yeager-portable-x64.zip"
    return "/" + name


def package_url(glapi, version, name):
    return "%s/packages/generic/yeager/%s/%s" % (glapi, version, name)


def link_body(glapi, version, name):
    return {
        "name": name,
        "url": package_url(glapi, version, name),
        "direct_asset_path": direct_path(name),
        "link_type": "package" if name.lower().endswith((".exe", ".zip")) else "other",
    }


def upload_asset(glapi, token, version, name, data):
    request = urllib.request.Request(
        package_url(glapi, version, name), data=data, method="PUT",
        headers={"PRIVATE-TOKEN": token,
                 "Content-Type": "application/octet-stream"},
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        raise MirrorError("GitLab upload HTTP %s for %s" % (exc.code, name))
    except urllib.error.URLError as exc:
        raise MirrorError("cannot upload %s: %s" % (name, exc.reason))


def create_release(glapi, token, tag, version, sha, release, assets):
    body = {
        "name": release.get("name") or ("Yeager %s" % version),
        "tag_name": tag,
        "ref": sha,
        "description": release.get("body") or "",
        "assets": {"links": assets},
    }
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    result = gl_request("POST", glapi + "/releases", token, data=data,
                        content_type="application/json; charset=utf-8")
    if result is None:
        raise MirrorError("GitLab release %s was not created" % tag)
    return result


def add_link(glapi, token, tag, link):
    data = json.dumps(link, ensure_ascii=False).encode("utf-8")
    result = gl_request("POST", "%s/releases/%s/assets/links" % (glapi, urllib.parse.quote(tag, safe="")),
                        token, data=data, content_type="application/json; charset=utf-8")
    if result is None:
        raise MirrorError("GitLab release link %s was not created" % link["name"])
    return result


def plan_master(repo, github, gitlab):
    hub_refs = ls_remote(repo, github, "refs/heads/master")
    lab_refs = ls_remote(repo, gitlab, "refs/heads/master")
    if "refs/heads/master" not in hub_refs or "refs/heads/master" not in lab_refs:
        raise MirrorError("cannot read master on both hosts")
    hub, lab = hub_refs["refs/heads/master"], lab_refs["refs/heads/master"]
    if hub == lab:
        return {"state": "equal", "hub": hub, "lab": lab}
    fetch_tip(repo, github, "refs/heads/master", SCRATCH + "hub")
    fetch_tip(repo, gitlab, "refs/heads/master", SCRATCH + "lab")
    hub_scratch, lab_scratch = SCRATCH + "hub", SCRATCH + "lab"
    if is_ancestor(repo, lab_scratch, hub_scratch):
        return {"state": "fast-forward", "hub": hub, "lab": lab}
    if is_ancestor(repo, hub_scratch, lab_scratch):
        raise MirrorError(
            "GitLab master %s has commits GitHub master %s lacks; resolve on "
            "GitHub first, this lane never forces" % (lab[:8], hub[:8]))
    raise MirrorError(
        "GitHub master %s and GitLab master %s are unrelated; this lane "
        "never forces" % (hub[:8], lab[:8]))


def plan_tags(repo, github, gitlab):
    hub = ls_remote(repo, github, "refs/tags/v*")
    lab = ls_remote(repo, gitlab, "refs/tags/v*")
    missing = sorted((t for t in hub if t not in lab), key=lambda r: version_key(r.rsplit("/", 1)[-1]))
    different = sorted(t for t in hub if t in lab and hub[t] != lab[t])
    lab_only = sorted(t for t in lab if t not in hub)
    if different:
        raise MirrorError(
            "these tags point to different commits on GitLab; fix them by "
            "hand, this lane never forces: " + ", ".join(t.rsplit("/", 1)[-1] for t in different))
    return {"hub": hub, "lab": lab, "missing": missing, "lab_only": lab_only}


def expected_sha(args, tag, asset, tmp):
    digest = (asset.get("digest") or "").replace("sha256:", "").lower()
    if digest:
        return digest
    return sha256_bytes(gh_download(args.github_repo, tag, asset["name"], tmp))


def verify_release_assets(repo, args, token, glapi, release, tag, push, tmp):
    version = tag.lstrip("v")
    gh_assets = distributed_assets(release)
    gh_by_name = {a["name"]: a for a in gh_assets}
    gl_release = gl_request("GET", "%s/releases/%s" % (glapi, urllib.parse.quote(tag, safe="")), token)
    if gl_release is None:
        if not push:
            print("  %s: GitLab release missing; would create it with %d asset(s)"
                  % (tag, len(gh_assets)))
            return 0
        print("  %s: creating GitLab release with %d asset(s)" % (tag, len(gh_assets)))
        links = []
        for name in sorted(gh_by_name):
            data = gh_download(args.github_repo, tag, name, tmp)
            expected = expected_sha(args, tag, gh_by_name[name], tmp)
            if sha256_bytes(data) != expected:
                raise MirrorError("GitHub asset %s does not match its digest" % name)
            upload_asset(glapi, token, version, name, data)
            links.append(link_body(glapi, version, name))
        create_release(glapi, token, tag, version, tag, release, links)
        return len(gh_assets)
    links = {link["name"]: link for link in (gl_release.get("assets") or {}).get("links", [])}
    changed = 0
    for name in sorted(gh_by_name):
        expected = expected_sha(args, tag, gh_by_name[name], tmp)
        if name not in links:
            if not push:
                print("  %s: asset %s missing on GitLab; would upload" % (tag, name))
                continue
            data = gh_download(args.github_repo, tag, name, tmp)
            if sha256_bytes(data) != expected:
                raise MirrorError("GitHub asset %s does not match its digest" % name)
            upload_asset(glapi, token, version, name, data)
            add_link(glapi, token, tag, link_body(glapi, version, name))
            print("  %s: uploaded %s" % (tag, name))
            changed += 1
            continue
        gl_data = download_bytes(links[name]["url"], token)
        actual = sha256_bytes(gl_data)
        if actual != expected:
            raise MirrorError(
                "release asset divergence on %s: %s is sha256:%s on GitHub but "
                "sha256:%s on GitLab; this lane never overwrites"
                % (tag, name, expected, actual))
    extra = sorted(name for name in links if name not in gh_by_name
                   and not name.lower().startswith(REFERENCE_PREFIXES))
    if extra:
        print("  %s: GitLab-only asset(s) left alone: %s" % (tag, ", ".join(extra)))
    return changed


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description="Mirror GitHub to GitLab without force")
    parser.add_argument("-Repo", "--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("-GitHub", "--github", default="origin")
    parser.add_argument("-GitLab", "--gitlab", default="gl")
    parser.add_argument("-GitHubRepo", "--github-repo", default="iamcino/Yeager")
    parser.add_argument("-GitLabProject", "--gitlab-project", default="cino-group/yeager")
    parser.add_argument("-GitLabUrl", "--gitlab-url", default="https://gitlab.com")
    parser.add_argument("-Push", "--push", action="store_true")
    parser.add_argument("-NoAssets", "--no-assets", action="store_true")
    parser.add_argument("-AllReleases", "--all-releases", action="store_true",
                        help="check every GitHub release instead of the latest")
    parser.add_argument("-Tag", "--tag", default=None,
                        help="limit the asset parity check to one v* tag")
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()

    try:
        print("== master")
        master = plan_master(repo, args.github, args.gitlab)
        if master["state"] == "equal":
            print("master equal at %s" % master["hub"][:8])
        else:
            print("master: GitHub %s -> GitLab %s (fast-forward only)"
                  % (master["hub"][:8], master["lab"][:8]))
            if args.push:
                run_git(repo, ["push", args.gitlab,
                               "%s:refs/heads/master" % master["hub"]])
                after = plan_master(repo, args.github, args.gitlab)
                if after["state"] != "equal":
                    raise MirrorError("master push did not converge")
                print("master fast-forwarded; both tips equal at %s" % after["hub"][:8])

        print("== tags")
        tags = plan_tags(repo, args.github, args.gitlab)
        for ref in tags["missing"]:
            tag = ref.rsplit("/", 1)[-1]
            print("tag %s: missing on GitLab%s" % (tag, "" if args.push else " (would push)"))
            if args.push:
                fetch_tip(repo, args.github, ref, SCRATCH + "tag")
                run_git(repo, ["push", args.gitlab, "%s:%s" % (SCRATCH + "tag", ref)])
        if tags["lab_only"]:
            print("tags only on GitLab (left alone): "
                  + ", ".join(r.rsplit("/", 1)[-1] for r in tags["lab_only"]))
        if not tags["missing"]:
            print("tags equal (%d)" % len(tags["hub"]))

        if args.no_assets:
            print("== assets skipped (-NoAssets)")
        else:
            print("== release-asset parity")
            token = read_token()
            if args.push and not token:
                raise MirrorError("no GitLab token: set GITLAB_TOKEN or save gitlab-token.clixml")
            glapi = "%s/api/v4/projects/%s" % (
                args.gitlab_url.rstrip("/"),
                urllib.parse.quote(args.gitlab_project, safe=""))
            releases = gh_releases(args.github_repo)
            releases = [r for r in releases if not r.get("draft")]
            if args.tag:
                releases = [r for r in releases if r.get("tag_name") == args.tag]
            elif not args.all_releases:
                releases = releases[:1]
            checked = 0
            with tempfile.TemporaryDirectory(prefix="yeager-mirror-") as tmp:
                for release in releases:
                    tag = release.get("tag_name") or ""
                    if not tag:
                        continue
                    verify_release_assets(repo, args, token, glapi, release, tag, args.push, tmp)
                    checked += 1
            print("release-asset parity checked on %d release(s)" % checked)

        print("\nPASS mirror %s" % ("applied" if args.push else "dry run; nothing pushed"))
        return 0
    except MirrorError as exc:
        print("FAIL %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
