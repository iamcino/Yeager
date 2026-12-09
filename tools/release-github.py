#!/usr/bin/env python3
# Publishes a Yeager GitLab release on GitHub (iamcino/Yeager) with exactly the same files.
# SPDX-License-Identifier: MIT

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


def parse_args(argv):
    values = {
        "tag": None,
        "gitlabproject": "cino-group/yeager",
        "gitlab": "https://gitlab.com",
        "githubrepo": os.environ.get("GITHUB_REPOSITORY") or "iamcino/Yeager",
        "waitminutes": 0,
    }
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: release-github.py -Tag <tag> [-GitLabProject <group/project>] [-GitLab <url>] [-GitHubRepo <owner/repo>] [-WaitMinutes <count>]")
            raise SystemExit(0)
        matched = False
        for key in list(values):
            name = "-" + key
            if low == name or low == "--" + key:
                i += 1
                if i >= len(argv):
                    raise ValueError(f"Missing value for {arg}")
                values[key] = argv[i]
                matched = True
                break
            for sep in (":", "="):
                prefix = name + sep
                if low.startswith(prefix) or low.startswith("-" + prefix):
                    values[key] = arg[len(prefix) + (1 if low.startswith("--") else 0):]
                    matched = True
                    break
            if matched:
                break
        if not matched:
            raise ValueError(f"Unknown argument: {arg}")
        i += 1
    if not values["tag"]:
        raise ValueError("Missing mandatory argument: -Tag")
    try:
        values["waitminutes"] = int(values["waitminutes"])
    except (TypeError, ValueError):
        raise ValueError("WaitMinutes must be an integer")
    return values


def step(text):
    print(f"\n== {text}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_bytes(url):
    req = urllib.request.Request(url, headers={"User-Agent": "yeager-release"})
    with urllib.request.urlopen(req) as response:
        return response.read()


def download_file(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "yeager-release"})
    with urllib.request.urlopen(req) as response, open(dest, "wb") as out:
        shutil.copyfileobj(response, out)


def run_checked(cmd):
    result = subprocess.run([str(x) for x in cmd])
    if result.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed with exit code {result.returncode}")


def verify_file(repo, path, thumb):
    result = subprocess.run([
        sys.executable, str(repo / "tools" / "signing" / "verify.py"),
        "-Path", str(path), "-ExpectedThumbprint", thumb, "-ProjectName", "Yeager"
    ])
    if result.returncode != 0:
        raise RuntimeError(f"verify.py failed with exit code {result.returncode}")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    try:
        tools = Path(__file__).resolve().parent
        repo = tools.parent
        preflight = subprocess.run([sys.executable, str(tools / "release_preflight.py")])
        if preflight.returncode != 0:
            raise RuntimeError("release preflight failed")

        api = f"{args['gitlab']}/api/v4/projects/{urllib.parse.quote(args['gitlabproject'], safe='')}"
        os.environ["CODESIGN_PROJECT_NAME"] = "Yeager"
        cert_path = repo / "docs" / "signing" / "Yeager-codesign.cer"
        sys.path.insert(0, str(repo / "tools" / "signing"))
        import common
        cert = common.load_cert(cert_path)
        try:
            thumb = common.thumbprint(cert).upper()
        finally:
            common.free_cert(cert)

        step(f"Reading GitLab release {args['tag']}")
        out = repo / "target" / "release-github" / args["tag"]
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True, exist_ok=True)
        release_json = out / "gitlab-release.json"
        deadline = time.time() + args["waitminutes"] * 60
        while True:
            try:
                release_json.write_bytes(download_bytes(f"{api}/releases/{urllib.parse.quote(args['tag'], safe='')}"))
                break
            except Exception as exc:
                if time.time() >= deadline:
                    raise RuntimeError(f"GitLab release {args['tag']} not found: {exc}")
                print("not there yet, waiting a minute")
                time.sleep(60)

        view = subprocess.run(["gh", "release", "view", args["tag"], "--repo", args["githubrepo"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        already_exists = view.returncode == 0
        if already_exists:
            print(f"GitHub release {args['tag']} already exists in {args['githubrepo']}; will update notes and clobber assets.")

        step("Shaping the GitHub notes")
        notes = out / f"{args['tag']}-notes.md"
        title_file = out / f"{args['tag']}-title.txt"
        assets_file = out / f"{args['tag']}-assets.txt"
        shape = subprocess.run([
            sys.executable, str(tools / "release_notes.py"), "github-notes",
            "--release-json", str(release_json), "--tag", args["tag"], "--gitlab", args["gitlab"],
            "--project", args["gitlabproject"], "--repo", str(repo), "--notes-out", str(notes),
            "--title-out", str(title_file), "--assets-out", str(assets_file)
        ])
        if shape.returncode != 0:
            raise RuntimeError("GitHub notes shaping failed")
        title = title_file.read_text(encoding="utf-8").strip()
        print(title)
        files = []
        for line in assets_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            name, url = line.split("\t", 1)
            dest = out / name
            for attempt in range(1, 6):
                try:
                    download_file(url, dest)
                    break
                except Exception:
                    if attempt >= 5:
                        raise
                    time.sleep(30 * attempt)
            print(f"  {name}")
            files.append(dest)

        step("Checking the files")
        sums_file = out / "SHA256SUMS.txt"
        if not sums_file.is_file():
            raise RuntimeError("SHA256SUMS.txt is missing from the GitLab release")
        for line in sums_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            expected, name = line.strip().split(None, 1)
            name = name.lstrip("*")
            actual = sha256_file(out / name).lower()
            if actual != expected.lower():
                raise RuntimeError(f"{name} does not match SHA256SUMS.txt")
            print(f"  {name} OK")

        exe = out / "yeager.exe"
        setup = next(iter(sorted(out.glob("Yeager-Setup-*.exe"))), None)
        zip_path = next(iter(sorted(out.glob("Yeager-*-portable-x64.zip"))), None)
        if not exe.is_file() or setup is None or zip_path is None:
            raise RuntimeError("yeager.exe, the installer or the portable zip is missing")
        verify_file(repo, exe, thumb)
        verify_file(repo, setup, thumb)
        check = repo / "target" / "release-github" / f"{args['tag']}-zip"
        if check.exists():
            shutil.rmtree(check)
        check.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(check)
            for inner in sorted(check.rglob("*.exe")):
                verify_file(repo, inner, thumb)
        finally:
            if check.exists():
                shutil.rmtree(check)

        if already_exists:
            step(f"Updating existing GitHub release {args['tag']}")
            run_checked(["gh", "release", "edit", args["tag"], "--repo", args["githubrepo"], "--title", title, "--notes-file", str(notes)])
            run_checked(["gh", "release", "upload", args["tag"], *files, "--repo", args["githubrepo"], "--clobber"])
        else:
            step(f"Creating GitHub release {args['tag']}")
            run_checked(["gh", "release", "create", args["tag"], *files, "--repo", args["githubrepo"], "--verify-tag", "--title", title, "--notes-file", str(notes)])
        print(f"Done: https://github.com/{args['githubrepo']}/releases/tag/{args['tag']}")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
