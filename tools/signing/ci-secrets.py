#!/usr/bin/env python3
# Securely loads GitHub Actions CI secrets onto the clipboard for easy one-time pasting.
# SPDX-License-Identifier: MIT

import base64
import ctypes
from ctypes import wintypes
import sys

import common


def set_clipboard_text(text):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.restype = wintypes.BOOL
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HANDLE
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HANDLE]
    kernel32.GlobalFree.restype = wintypes.HANDLE

    data = (text + "\0").encode("utf-16-le")
    if not user32.OpenClipboard(None):
        raise ctypes.WinError(ctypes.get_last_error())
    handle = None
    try:
        if not user32.EmptyClipboard():
            raise ctypes.WinError(ctypes.get_last_error())
        handle = kernel32.GlobalAlloc(0x0042, len(data))
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        locked = kernel32.GlobalLock(handle)
        if not locked:
            raise ctypes.WinError(ctypes.get_last_error())
        ctypes.memmove(locked, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(13, handle):
            raise ctypes.WinError(ctypes.get_last_error())
        handle = None
    finally:
        if handle:
            kernel32.GlobalFree(handle)
        user32.CloseClipboard()


def parse_args(argv):
    project = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()
        if low in ("-h", "-?", "--help"):
            print("Usage: ci-secrets.py [-ProjectName <name>]")
            raise SystemExit(0)
        if low in ("-projectname", "--projectname"):
            i += 1
            if i >= len(argv):
                raise ValueError(f"Missing value for {arg}")
            project = argv[i]
        elif low.startswith("-projectname:") or low.startswith("--projectname:") or low.startswith("-projectname=") or low.startswith("--projectname="):
            project = arg.split(":" if ":" in arg else "=", 1)[1]
        else:
            raise ValueError(f"Unknown argument: {arg}")
        i += 1
    return project


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        project = parse_args(argv)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    try:
        if project:
            common.configure(project)
        if not common.LOCAL_PFX_PATH.is_file():
            raise RuntimeError(f"PFX not found: {common.LOCAL_PFX_PATH}. Run new-cert.py first.")
        if not common.PASSWORD_PATH.is_file():
            raise RuntimeError(f"DPAPI password file not found: {common.PASSWORD_PATH}")

        thumbprint = common.get_pinned_thumbprint()
        upper_name = common.PROJECT_NAME.upper()
        print("\n=== GITHUB ACTIONS CI SECRETS SETUP ===")
        print("Go to: Repository Settings -> Secrets and variables -> Actions\n")
        try:
            set_clipboard_text(base64.b64encode(common.LOCAL_PFX_PATH.read_bytes()).decode("ascii"))
            print(f"[1/2] Secret: CODESIGN_PFX_BASE64 (or {upper_name}_SIGN_PFX_BASE64)")
            print("      Base64 PFX has been copied to clipboard!")
            input("      Paste into GitHub Actions Secret, then press Enter to continue: ")

            password = common.read_password(common.PASSWORD_PATH)
            set_clipboard_text(password)
            print(f"[2/2] Secret: CODESIGN_PFX_PASSWORD (or {upper_name}_SIGN_PFX_PASSWORD)")
            print("      PFX password has been copied to clipboard!")
            input("      Paste into GitHub Actions Secret, then press Enter to continue: ")
        finally:
            set_clipboard_text(" ")
            print("\nClipboard cleared.")
        print(f"\nVariable: CODESIGN_EXPECTED_THUMBPRINT (or {upper_name}_EXPECTED_THUMBPRINT)")
        print(f"Value: {thumbprint}")
        print("(This thumbprint is not secret, add as a repository variable)\n")
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
