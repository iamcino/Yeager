#!/usr/bin/env python3
# Builds, signs and publishes a Yeager release on GitLab with the same files the GitHub
# release workflow ships. levi.exe is never shipped.
# SPDX-License-Identifier: MIT

import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile


def parse_args(argv):
    values = {
        "repo": str(Path(__file__).resolve().parents[1]),
        "ref": "master",
        "project": os.environ.get("CI_PROJECT_PATH") or "cino-group/yeager",
        "gitlab": os.environ.get("CI_SERVER_URL") or "https://gitlab.com",
        "githubrepo": "iamcino/Yeager",
        "pfxpath": None,
        "fromgithub": False,
        "assetsdir": None,
        "skiptests": False,
        "prerelease": False,
        "dryrun": False,
    }
    value_keys = {"repo", "ref", "project", "gitlab", "githubrepo", "pfxpath", "assetsdir"}
    switch_keys = {"fromgithub", "skiptests", "prerelease", "dryrun"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: release-gitlab.py [-Repo <dir>] [-Ref <ref>] [-Project <group/project>] [-GitLab <url>] [-GitHubRepo <owner/repo>] [-PfxPath <file>] [-FromGitHub] [-AssetsDir <dir>] [-SkipTests] [-Prerelease] [-DryRun]")
            raise SystemExit(0)
        matched = False
        for key in switch_keys:
            if low in ("-" + key, "--" + key):
                values[key] = True
                matched = True
                break
        if not matched:
            for key in value_keys:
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
    return values


def step(text):
    print(f"\n== {text}", flush=True)


def run_checked(cmd, cwd=None):
    result = subprocess.run([str(x) for x in cmd], cwd=cwd)
    if result.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed with exit code {result.returncode}")
    return result


def quiet_git(repo, args):
    subprocess.run(["git", "-C", str(repo), *[str(a) for a in args]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def request_json(method, url, headers=None, data=None, content_type=None):
    req_headers = dict(headers or {})
    if content_type:
        req_headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req) as response:
        raw = response.read()
    return json.loads(raw.decode("utf-8")) if raw else None


def download(url, headers, dest):
    req = urllib.request.Request(url, headers=dict(headers))
    with urllib.request.urlopen(req) as response, open(dest, "wb") as out:
        shutil.copyfileobj(response, out)


def copy_tree_children(source, dest):
    for child in Path(source).iterdir():
        target = Path(dest) / child.name
        if child.is_dir():
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(child, target)
        else:
            shutil.copy2(child, target)


def make_zip(stage, zip_path):
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(Path(stage).rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(stage).as_posix())


def cert_thumbprint(path):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "signing"))
    import common
    cert = common.load_cert(path)
    try:
        return common.thumbprint(cert)
    finally:
        common.free_cert(cert)


def cert_in_my(pin):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "signing"))
    import common
    store = common.store_open()
    try:
        cert = common.find_cert(store, pin)
        if cert:
            common.free_cert(cert)
            return True
        return False
    finally:
        common.store_close(store)


def read_dpapi_secret(path):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "signing"))
    import common
    return common.read_password(path)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    work = None
    repo = Path(args["repo"]).resolve()
    original_cwd = Path.cwd()
    tools = Path(__file__).resolve().parent
    try:
        preflight = subprocess.run([sys.executable, str(tools / "release_preflight.py")])
        if preflight.returncode != 0:
            raise RuntimeError("release preflight failed")

        os.environ["CODESIGN_PROJECT_NAME"] = "Yeager"
        secrets_dir = Path(os.environ.get("LOCALAPPDATA", "")) / "Yeager-signing"
        project_id = urllib.parse.quote(args["project"], safe="")
        api = f"{args['gitlab']}/api/v4/projects/{project_id}"

        token = os.environ.get("GITLAB_TOKEN")
        token_file = secrets_dir / "gitlab-token.clixml"
        if not token and token_file.is_file():
            token = read_dpapi_secret(token_file)
        headers = {"PRIVATE-TOKEN": token} if token else {"PRIVATE-TOKEN": ""}
        if not token and os.environ.get("CI_JOB_TOKEN"):
            headers = {"JOB-TOKEN": os.environ["CI_JOB_TOKEN"]}
        elif not token and not args["dryrun"]:
            token = getpass.getpass("GitLab access token (scope: api): ")
            headers = {"PRIVATE-TOKEN": token}
        if token:
            os.environ["GITLAB_TOKEN"] = token

        step(f"Preparing a clean copy of {args['ref']}")
        result = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", args["ref"] + "^{commit}"], capture_output=True)
        if result.returncode != 0:
            raise RuntimeError(f"Unknown ref {args['ref']}")
        commit = result.stdout.decode("utf-8", errors="replace").strip()
        work = repo / "target" / "release-gitlab" / f"src-{commit[:8]}"
        if work.exists():
            quiet_git(repo, ["worktree", "remove", "--force", work])
            shutil.rmtree(work, ignore_errors=True)
        run_checked(["git", "-C", repo, "worktree", "add", "--detach", work, commit])

        os.chdir(work)
        signing_src = repo / "tools" / "signing"
        signing_dst = work / "tools" / "signing"
        signing_dst.mkdir(parents=True, exist_ok=True)
        for src in signing_src.glob("*.py"):
            shutil.copy2(src, signing_dst / src.name)
        cert_src = repo / "docs" / "signing" / "Yeager-codesign.cer"
        cert_dst_dir = work / "docs" / "signing"
        cert_dst_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cert_src, cert_dst_dir / cert_src.name)

        cargo = (work / "Cargo.toml").read_text(encoding="utf-8")
        match = re.search(r"(?ms)^\[workspace\.package\].*?^version\s*=\s*\"([^\"]+)\"", cargo)
        if not match:
            raise RuntimeError("No workspace version in Cargo.toml")
        version = match.group(1)
        tag = "v" + version
        print(f"Version {version}, tag {tag}, commit {commit}")
        if os.environ.get("CI_COMMIT_TAG") and os.environ["CI_COMMIT_TAG"] != tag:
            raise RuntimeError(f"Tag {os.environ['CI_COMMIT_TAG']} does not match the Cargo.toml version {version}")
        if "-" in version and not args["prerelease"]:
            raise RuntimeError(f"{version} is a pre-release. Pass -Prerelease if it really should become the latest GitLab release.")

        if not args["dryrun"]:
            exists = True
            try:
                request_json("GET", f"{api}/releases/{tag}", headers)
            except Exception:
                exists = False
            if exists:
                raise RuntimeError(f"GitLab release {tag} already exists. Delete it first or raise the version.")

        out = work / "release-out"
        out.mkdir(parents=True, exist_ok=True)
        setup = f"Yeager-Setup-{version}.exe"
        zip_name = f"Yeager-{version}-portable-x64.zip"

        if args["fromgithub"] or args["assetsdir"]:
            if args["fromgithub"]:
                step(f"Downloading GitHub release {tag}")
                gh_headers = {"User-Agent": "yeager-release"}
                if os.environ.get("GITHUB_TOKEN"):
                    gh_headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
                gh = request_json("GET", f"https://api.github.com/repos/{args['githubrepo']}/releases/tags/{tag}", gh_headers)
                for asset in gh.get("assets") or []:
                    if asset.get("name", "").lower().startswith("levi"):
                        continue
                    download(asset["url"], {**gh_headers, "Accept": "application/octet-stream"}, out / asset["name"])
                    print(f"  {asset['name']}")
            else:
                for item in Path(args["assetsdir"]).iterdir():
                    if item.is_file() and not item.name.lower().startswith("levi"):
                        shutil.copy2(item, out / item.name)

            step("Checking the files")
            for name in ("yeager.exe", setup, zip_name, "SHA256SUMS.txt"):
                if not (out / name).is_file():
                    raise RuntimeError(f"{name} is missing from the release files")
            for target in (out / "yeager.exe", out / setup):
                verify = subprocess.run([sys.executable, str(work / "tools" / "signing" / "verify.py"), "-Path", str(target)])
                if verify.returncode != 0:
                    raise RuntimeError(f"verify.py failed with exit code {verify.returncode}")
            sums = []
            for line in (out / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                expected, name = line.strip().split(None, 1)
                name = name.lstrip("*")
                if name.lower().startswith("levi"):
                    continue
                actual = sha256_file(out / name).lower()
                if actual != expected.lower():
                    raise RuntimeError(f"{name} does not match SHA256SUMS.txt")
                print(f"  {name} OK")
                sums.append(f"{expected}  {name}")
            (out / "SHA256SUMS.txt").write_bytes(("\n".join(sums) + "\n").encode("utf-8"))
        else:
            devkit = Path(r"C:\Soft\w64devkit\bin")
            if devkit.is_dir() and str(devkit).lower() not in os.environ.get("PATH", "").lower():
                os.environ["PATH"] = str(devkit) + os.pathsep + os.environ.get("PATH", "")

            os.environ["CARGO_TARGET_DIR"] = str(repo / "target" / "release-gitlab")
            if not args["skiptests"]:
                step("Testing")
                run_checked(["cargo", "test", "--locked", "--workspace", "--exclude", "levi"], cwd=work)
            step("Building yeager.exe (release)")
            built = False
            for attempt in range(1, 4):
                result = subprocess.run(["cargo", "build", "--locked", "--release", "-p", "yeager"], cwd=work)
                if result.returncode == 0:
                    built = True
                    break
                print(f"cargo build failed (try {attempt} of 3), retrying")
            if not built:
                raise RuntimeError("cargo build failed")
            dist = work / "dist"
            dist.mkdir(parents=True, exist_ok=True)
            shutil.copy2(Path(os.environ["CARGO_TARGET_DIR"]) / "release" / "yeager.exe", dist / "yeager.exe")

            pinned = cert_thumbprint(work / "docs" / "signing" / "Yeager-codesign.cer")
            sign_extra = []
            if not cert_in_my(pinned):
                local_pfx = repo / ".signing" / "Yeager-codesign.pfx"
                pfx_path = args["pfxpath"] or (str(local_pfx) if local_pfx.is_file() else None)
                if not pfx_path:
                    raise RuntimeError(f"No signing key: certificate {pinned} is not in CurrentUser\\My and no PFX was given (-PfxPath).")
                if not os.environ.get("CODESIGN_PFX_PASSWORD"):
                    pw_file = secrets_dir / "pfx-password.clixml"
                    password = read_dpapi_secret(pw_file) if pw_file.is_file() else getpass.getpass("PFX password: ")
                    os.environ["CODESIGN_PFX_PASSWORD"] = password
                sign_extra = ["-PfxPath", pfx_path]
                print(f"Signing with {pfx_path}")
            else:
                print("Signing with the certificate in CurrentUser\\My")

            def sign(file, json_name):
                result = subprocess.run([sys.executable, str(work / "tools" / "signing" / "sign.py"), "-Path", str(file), *sign_extra], cwd=work)
                if result.returncode != 0:
                    raise RuntimeError(f"sign.py failed with exit code {result.returncode}")
                result = subprocess.run([sys.executable, str(work / "tools" / "signing" / "verify.py"), "-Path", str(file), "-JsonPath", str(out / json_name)], cwd=work)
                if result.returncode != 0:
                    raise RuntimeError(f"verify.py failed with exit code {result.returncode}")

            try:
                step("Signing yeager.exe")
                sign(dist / "yeager.exe", "yeager-signature.json")

                step("Building the installer")
                iscc = shutil.which("iscc")
                if not iscc:
                    # pathlib cannot glob absolute wildcard roots portably; use glob module here.
                    import glob
                    candidates = []
                    for pattern in (
                        str(Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Inno Setup*" / "ISCC.exe"),
                        str(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Inno Setup*" / "ISCC.exe"),
                        str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup*" / "ISCC.exe"),
                        r"C:\Soft\Inno Setup*\ISCC.exe",
                    ):
                        candidates.extend(glob.glob(pattern))
                    if candidates:
                        iscc = sorted(candidates, reverse=True)[0]
                if not iscc:
                    raise RuntimeError('Inno Setup not found. Run "winget install JRSoftware.InnoSetup" and try again.')
                numeric = re.sub(r"-.*$", "", version) + ".0"
                run_checked([iscc, "/Q", "installer\\setup.iss", f"/DAppVersion={version}", f"/DNumericVersion={numeric}"], cwd=work)
                step("Signing the installer")
                sign(dist / setup, f"Yeager-Setup-{version}-signature.json")
            finally:
                os.environ.pop("CODESIGN_PFX_PASSWORD", None)

            step("Packaging")
            stage = dist / "Yeager-portable"
            stage.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dist / "yeager.exe", stage / "yeager.exe")
            shutil.copy2(work / "LICENSE", stage / "LICENSE")
            shutil.copy2(work / "THIRD-PARTY-NOTICES.md", stage / "THIRD-PARTY-NOTICES.md")
            if (work / "licenses").exists():
                licenses_target = stage / "licenses"
                if licenses_target.exists():
                    shutil.rmtree(licenses_target)
                shutil.copytree(work / "licenses", licenses_target)
            zipped = False
            for attempt in range(1, 7):
                try:
                    make_zip(stage, out / zip_name)
                    zipped = True
                    break
                except Exception as exc:
                    print(f"  Packaging zip attempt {attempt} failed: {exc} -- retrying in 15s")
                    import time
                    time.sleep(15)
            if not zipped:
                raise RuntimeError("Compress-Archive failed after 6 attempts")
            shutil.copy2(dist / "yeager.exe", out / "yeager.exe")
            shutil.copy2(dist / setup, out / setup)
            shutil.copy2(work / "docs" / "signing" / "Yeager-codesign.cer", out / "Yeager-codesign.cer")
            shutil.copy2(work / "LICENSE", out / "LICENSE")
            shutil.copy2(work / "THIRD-PARTY-NOTICES.md", out / "THIRD-PARTY-NOTICES.md")
            lines = []
            for name in (setup, zip_name, "yeager.exe"):
                lines.append(f"{sha256_file(out / name).lower()}  {name}")
            (out / "SHA256SUMS.txt").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
            for line in lines:
                print(f"  {line}")

        step("Extracting the release notes")
        blob = f"{args['gitlab']}/{args['project']}/-/blob/master"
        thumb = cert_thumbprint(work / "docs" / "signing" / "Yeager-codesign.cer")
        notes_result = subprocess.run([
            sys.executable, str(tools / "release_notes.py"), "extract", "--repo", str(work),
            "--fallback-repo", str(repo), "--version", version, "--setup", setup, "--thumb", thumb,
            "--blob-base", blob, "--out", str(out / "release-notes.md")
        ])
        if notes_result.returncode != 0:
            raise RuntimeError("release notes extract failed")

        files = sorted(p.name for p in out.iterdir() if p.is_file() and p.name != "release-notes.md" and not p.name.lower().startswith("levi"))
        if args["dryrun"]:
            step(f"Dry run: nothing uploaded. Files are in {out}")
            for name in files:
                print(f"  {name}")
            keep = repo / "target" / "release-gitlab" / f"out-{version}"
            if keep.exists():
                shutil.rmtree(keep)
            shutil.move(str(out), str(keep))
            print(f"Kept in {keep}")
            return 0

        step("Uploading to the GitLab package registry")
        stable = {setup: "Yeager-Setup.exe", zip_name: "Yeager-portable-x64.zip"}
        links = []
        for name in files:
            url = f"{api}/packages/generic/yeager/{version}/{name}"
            upload_headers = dict(headers)
            upload_headers["Content-Type"] = "application/octet-stream"
            req = urllib.request.Request(url, data=(out / name).read_bytes(), headers=upload_headers, method="PUT")
            with urllib.request.urlopen(req) as response:
                response.read()
            print(f"  {name}")
            direct = stable.get(name, name)
            links.append({
                "name": name,
                "url": url,
                "direct_asset_path": "/" + direct,
                "link_type": "package" if name.lower().endswith((".exe", ".zip")) else "other",
            })

        step(f"Creating release {tag}")
        links_file = out / "release-links.json"
        links_file.write_text(json.dumps(links, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        publish = subprocess.run([
            sys.executable, str(tools / "release_notes.py"), "publish-gitlab", "--api", api,
            "--tag", tag, "--name", f"Yeager {version}", "--ref", commit,
            "--notes-file", str(out / "release-notes.md"), "--links-file", str(links_file)
        ])
        if publish.returncode != 0:
            raise RuntimeError(f"GitLab release {tag} was not created")
        print(f"Done: {args['gitlab']}/{args['project']}/-/releases/{tag}")
        print(f"Latest installer: {args['gitlab']}/{args['project']}/-/releases/permalink/latest/downloads/Yeager-Setup.exe")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        try:
            os.chdir(repo)
        except Exception:
            os.chdir(original_cwd)
        if work is not None:
            quiet_git(repo, ["worktree", "remove", "--force", work])


if __name__ == "__main__":
    sys.exit(main())
