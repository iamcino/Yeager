#!/usr/bin/env python3
# Yeager - build release binary and assemble dist\
# Requires: Rust toolchain plus a resource compiler for the embedded
# icon/manifest: windres (w64devkit/MSYS2) for the GNU toolchain, or the
# Windows SDK rc.exe for MSVC. If Explorer still shows an old icon after a
# rebuild, refresh its icon cache with ie4uinit.exe -show.
# SPDX-License-Identifier: MIT

from pathlib import Path
import shutil
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parent
    print("Building Yeager (release)...")
    result = subprocess.run(["cargo", "build", "--release"], cwd=root)
    if result.returncode != 0:
        return 1

    exe = root / "target" / "release" / "yeager.exe"
    if not exe.is_file():
        print(f"Build did not produce {exe}", file=sys.stderr)
        return 1

    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(exe, dist / "yeager.exe")

    levi_exe = root / "target" / "release" / "levi.exe"
    if levi_exe.is_file():
        shutil.copyfile(levi_exe, dist / "levi.exe")
        levi_size = round(levi_exe.stat().st_size / 1024)
        print(f"Done. dist\\levi.exe ({levi_size} KB)")

    size = round(exe.stat().st_size / (1024 * 1024), 1)
    print(f"Done. dist\\yeager.exe ({size} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
