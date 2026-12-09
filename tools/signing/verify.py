#!/usr/bin/env python3
# Verifies the Authenticode signature, pinned thumbprint, and RFC 3161 timestamp of a binary.
# SPDX-License-Identifier: MIT

import json
from pathlib import Path
import sys

import common


def parse_args(argv):
    values = {"path": None, "expectedthumbprint": None, "jsonpath": None, "projectname": None}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: verify.py -Path <file> [-ExpectedThumbprint <sha1>] [-JsonPath <file>] [-ProjectName <name>]")
            raise SystemExit(0)
        matched = False
        for key in values:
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

        info = common.verify_signature(path, pinned)
        print(f"Authenticode Signature Verified: {path}")
        print(f"  Signer     : {info['signer']}")
        print(f"  Thumbprint : {info['thumbprintSha1']}")
        print(f"  Timestamp  : {info['timestampAuthority']}")
        print(f"  Status     : {info['status']}")

        if args["jsonpath"]:
            out = {
                "file": info["file"],
                "sha256": info["sha256"],
                "signer": info["signer"],
                "thumbprintSha1": info["thumbprintSha1"],
                "keyAlgorithm": info["keyAlgorithm"],
                "signatureAlgorithm": info["signatureAlgorithm"],
                "certificateNotAfter": info["certificateNotAfter"],
                "selfSigned": info["selfSigned"],
                "timestampAuthority": info["timestampAuthority"],
                "status": info["status"],
                "verifiedAt": info["verifiedAt"],
            }
            json_path = Path(args["jsonpath"])
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
            print(f"  Report     : {json_path}")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
