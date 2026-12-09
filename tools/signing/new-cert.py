#!/usr/bin/env python3
# Generates a dedicated self-signed code signing certificate (ECDSA P-256 + SHA-256).
# SPDX-License-Identifier: MIT

from datetime import datetime, timezone
import os
import sys

import common


def parse_args(argv):
    values = {"projectname": None, "subject": None, "years": 2, "force": False}
    value_keys = {"projectname", "subject", "years"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: new-cert.py [-ProjectName <name>] [-Subject <subject>] [-Years <count>] [-Force]")
            raise SystemExit(0)
        if low in ("-force", "--force"):
            values["force"] = True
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
    try:
        values["years"] = int(values["years"])
    except (TypeError, ValueError):
        raise ValueError("Years must be an integer")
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
        project = common.PROJECT_NAME
        subject = args["subject"] or f"CN={project}, O={os.environ.get('USERNAME', '')}, C=VN"

        if (common.LOCAL_PFX_PATH.exists() or common.PUBLIC_CERT_PATH.exists()) and not args["force"]:
            raise RuntimeError(f"A signing certificate already exists ({common.PUBLIC_CERT_PATH}). Use -Force only when intentionally rotating.")

        common.SIGNING_DIR.mkdir(parents=True, exist_ok=True)
        common.PUBLIC_CERT_PATH.parent.mkdir(parents=True, exist_ok=True)
        common.PASSWORD_PATH.parent.mkdir(parents=True, exist_ok=True)

        print(f"Generating self-signed ECDSA code signing certificate for '{project}'...")
        details = common.create_certificate(subject, args["years"], common.PUBLIC_CERT_PATH, common.LOCAL_PFX_PATH, common.PASSWORD_PATH)
        thumbprint = details["thumbprintSha1"]
        expiry = datetime.strptime(details["certificateNotAfter"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone()
        print("Code signing certificate created successfully!")
        print(f"  Project     : {project}")
        print(f"  Subject     : {details['signer']}")
        print(f"  Thumbprint  : {thumbprint}")
        print(f"  Valid until : {expiry:%Y-%m-%d}")
        print(f"  Public CER  : {common.PUBLIC_CERT_PATH} (commit to Git)")
        print(f"  Private PFX : {common.LOCAL_PFX_PATH} (NEVER commit to Git)")
        print("\nNext steps:")
        print("  1. Run 'verify.py' to test pinning.")
        print("  2. Run 'trust-dev.py' if you want this development machine to trust the cert.")
        print("  3. Run 'ci-secrets.py' to prepare secrets for GitHub Actions CI.")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
