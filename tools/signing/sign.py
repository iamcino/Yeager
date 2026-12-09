#!/usr/bin/env python3
# Signs a Windows executable/installer with RFC 3161 timestamping and retry logic.
# SPDX-License-Identifier: MIT

import os
from pathlib import Path
import re
import subprocess
import sys
import time

import common


def parse_args(argv):
    values = {"path": None, "pfxpath": None, "expectedthumbprint": None, "timestampurl": [], "projectname": None}
    keymap = {"path": "path", "pfxpath": "pfxpath", "expectedthumbprint": "expectedthumbprint", "timestampurl": "timestampurl", "projectname": "projectname"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: sign.py -Path <file> [-PfxPath <file>] [-ExpectedThumbprint <sha1>] [-TimestampUrl <url>[,<url>...]] [-ProjectName <name>]")
            raise SystemExit(0)
        matched = False
        for key in keymap:
            name = "-" + key
            value = None
            if low == name or low == "--" + key:
                i += 1
                if i >= len(argv):
                    raise ValueError(f"Missing value for {arg}")
                value = argv[i]
                matched = True
            else:
                for sep in (":", "="):
                    prefix = name + sep
                    if low.startswith(prefix) or low.startswith("-" + prefix):
                        value = arg[len(prefix) + (1 if low.startswith("--") else 0):]
                        matched = True
                        break
            if matched:
                if key == "timestampurl":
                    values[key].extend(part for part in value.split(",") if part)
                else:
                    values[key] = value
                break
        if not matched:
            raise ValueError(f"Unknown argument: {arg}")
        i += 1
    if not values["path"]:
        raise ValueError("Missing mandatory argument: -Path")
    return values


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = parse_args(argv)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    try:
        if args["projectname"]:
            common.configure(args["projectname"])
        path = str(Path(args["path"]).resolve(strict=True))
        pinned = common.get_pinned_thumbprint()
        expected = args["expectedthumbprint"]
        if expected and expected.upper() != pinned:
            raise RuntimeError(f"Expected thumbprint {expected} does not match the pinned public certificate ({pinned}).")

        urls = [u for u in args["timestampurl"] if u]
        if not urls:
            urls = list(common.DEFAULT_TIMESTAMP_URLS)
        for url in urls:
            if re.search(r"example\.(com|org|net)", url, re.IGNORECASE):
                raise RuntimeError(f"Refusing placeholder domain as timestamp server: {url}")

        signtool = common.get_signtool()
        if args["pfxpath"]:
            alt_name = f"{common.PROJECT_NAME.upper()}_SIGN_PFX_PASSWORD"
            password = os.environ.get("CODESIGN_PFX_PASSWORD") or os.environ.get(alt_name)
            if not password:
                raise RuntimeError("Environment variable CODESIGN_PFX_PASSWORD is not set.")
            pfx_thumbprint = common.inspect_pfx(args["pfxpath"], password)
            if pfx_thumbprint.upper() != pinned:
                raise RuntimeError(f"PFX thumbprint ({pfx_thumbprint}) does not match pinned certificate ({pinned}).")
            cert_args = ["/f", args["pfxpath"], "/p", password]
        else:
            store = common.store_open()
            try:
                existing = common.find_cert(store, pinned)
                if not existing:
                    raise RuntimeError(f"Pinned certificate {pinned} not found in Cert:\\CurrentUser\\My. Run new-cert.py first.")
                common.free_cert(existing)
            finally:
                common.store_close(store)
            cert_args = ["/sha1", pinned, "/s", "My"]

        signed = False
        for url in urls:
            for attempt in range(1, 4):
                if signed:
                    break
                print(f"Signing '{path}' with TSA '{url}' (attempt {attempt}/3)...", flush=True)
                result = subprocess.run([signtool, "sign", "/fd", "sha256", "/tr", url, "/td", "sha256", *cert_args, path])
                if result.returncode == 0:
                    signed = True
                    print(f"Successfully signed and timestamped by {url}")
                else:
                    print(f"WARNING: Signing with {url} failed (attempt {attempt}/3). Retrying...", file=sys.stderr)
                    time.sleep(2 * attempt)
            if signed:
                break

        if not signed:
            raise RuntimeError("Signing failed on all timestamp authorities. An untimestamped binary must not be released.")

        verify_cmd = [sys.executable, str(Path(__file__).with_name("verify.py")), "-Path", path, "-ExpectedThumbprint", pinned]
        if args["projectname"]:
            verify_cmd += ["-ProjectName", args["projectname"]]
        verify = subprocess.run(verify_cmd)
        if verify.returncode != 0:
            raise RuntimeError(f"verify.py failed with exit code {verify.returncode}")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
