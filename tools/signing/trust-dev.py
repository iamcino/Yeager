#!/usr/bin/env python3
# Configures local developer machine trust for the project's code signing certificate.
# SPDX-License-Identifier: MIT

import sys

import common


def parse_args(argv):
    values = {"remove": False, "projectname": None}
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: trust-dev.py [-Remove] [-ProjectName <name>]")
            raise SystemExit(0)
        if low in ("-remove", "--remove"):
            values["remove"] = True
        elif low in ("-projectname", "--projectname"):
            i += 1
            if i >= len(argv):
                raise ValueError(f"Missing value for {arg}")
            values["projectname"] = argv[i]
        elif low.startswith("-projectname:") or low.startswith("--projectname:") or low.startswith("-projectname=") or low.startswith("--projectname="):
            values["projectname"] = arg.split(":" if ":" in arg else "=", 1)[1]
        else:
            raise ValueError(f"Unknown argument: {arg}")
        i += 1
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
        thumbprint = common.get_pinned_thumbprint()
        for store_name in ("Root", "TrustedPublisher"):
            store = common.store_open(store_name)
            try:
                if args["remove"]:
                    if common.remove_cert(store, thumbprint):
                        print(f"Removed {thumbprint} from CurrentUser\\{store_name}")
                else:
                    cert = common.load_cert(common.PUBLIC_CERT_PATH)
                    try:
                        common.add_cert(store, cert)
                    finally:
                        common.free_cert(cert)
                    print(f"Trusted {thumbprint} in CurrentUser\\{store_name}")
            finally:
                common.store_close(store)
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
