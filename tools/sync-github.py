#!/usr/bin/env python3
# Makes github.com/iamcino/Yeager an exact mirror of gitlab.com/cino-group/yeager: same master, same v* tags.
# SPDX-License-Identifier: MIT

import re
import subprocess
import sys
from pathlib import Path


def parse_args(argv):
    values = {"gitlab": "gl", "github": "origin", "push": False}
    value_keys = {"gitlab", "github"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: sync-github.py [-GitLab <remote>] [-GitHub <remote>] [-Push]")
            raise SystemExit(0)
        if low in ("-push", "--push"):
            values["push"] = True
        else:
            matched = False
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
    print(f"\n== {text}")


def run_git(repo, args, check=True):
    result = subprocess.run(["git.exe", "-C", str(repo), *[str(a) for a in args]], capture_output=True)
    out = (result.stdout + result.stderr).decode("utf-8", errors="replace")
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(str(a) for a in args)} failed:\n{out.rstrip()}")
    return result.returncode, out


def version_key(ref):
    text = re.sub(r"^refs/tags/v", "", ref)
    text = re.sub(r"-.*$", "", text)
    parts = []
    for piece in text.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    repo = Path(__file__).resolve().parents[1]
    try:
        step(f"Fetching {args['gitlab']} and {args['github']}")
        run_git(repo, ["fetch", "--prune", "--tags", args["gitlab"]])
        run_git(repo, ["fetch", "--prune", args["github"]])

        _, lab_out = run_git(repo, ["rev-parse", f"{args['gitlab']}/master"])
        _, hub_out = run_git(repo, ["rev-parse", f"{args['github']}/master"])
        lab = lab_out.splitlines()[0].strip()
        hub = hub_out.splitlines()[0].strip()
        print(f"GitLab master {lab[:8]}, GitHub master {hub[:8]}")
        rc, _ = run_git(repo, ["merge-base", "--is-ancestor", hub, lab], check=False)
        if rc != 0:
            raise RuntimeError("GitHub master has commits GitLab master lacks. Merge them on GitLab first; this script never forces a push.")

        def remote_tags(remote):
            _, out = run_git(repo, ["ls-remote", "--tags", remote, "refs/tags/v*"])
            tags = {}
            for line in out.splitlines():
                if not line.strip():
                    continue
                sha, ref = re.split(r"\s+", line.strip(), maxsplit=1)
                if not ref.endswith("^{}"):
                    tags[ref] = sha
            return tags

        lab_tags = remote_tags(args["gitlab"])
        hub_tags = remote_tags(args["github"])
        missing = sorted((ref for ref in lab_tags if ref not in hub_tags), key=version_key)
        different = [ref for ref in lab_tags if ref in hub_tags and hub_tags[ref] != lab_tags[ref]]
        if different:
            raise RuntimeError("These tags point elsewhere on GitHub; fix them by hand: " + ", ".join(different))

        step("Plan")
        print("master is already the same" if lab == hub else f"master: {hub[:8]} -> {lab[:8]}")
        print("tags to push: " + ", ".join(ref.replace("refs/tags/", "") for ref in missing) if missing else "no new tags")
        extra = [ref for ref in hub_tags if ref not in lab_tags]
        if extra:
            print("only on GitHub (left alone): " + ", ".join(ref.replace("refs/tags/", "") for ref in extra))

        if not args["push"]:
            print("\nNothing pushed. Run again with -Push.")
            return 0

        if lab != hub:
            step("Pushing master")
            run_git(repo, ["push", args["github"], f"{lab}:refs/heads/master"])
        for ref in missing:
            step("Pushing " + ref.replace("refs/tags/", ""))
            run_git(repo, ["push", args["github"], f"{ref}:{ref}"])
        print(f"\nGitHub mirrors GitLab master at {lab[:8]}.")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
