#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture suite for tools/ci_scope.py. Never touches the working tree."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ci_scope


def need(*paths):
    return ci_scope.scope(list(paths))


class ScopeTests(unittest.TestCase):
    def test_words_and_pictures_need_nothing(self):
        found = need("README.md", "CHANGELOG.vi.md", "docs/guide.md", "assets/screenshots/home-dark-vi.png", "tools/route_map.py", ".github/workflows/release.yml")
        self.assertEqual(found, {"tests": "", "dns": False, "audit": False, "installer": False})

    def test_the_look_needs_the_app_only(self):
        found = need("crates/app/ui/home.slint", "crates/app/src/look.rs", "assets/icons/yeager-wool.ico")
        self.assertEqual((found["tests"], found["dns"]), ("-p yeager -p yeager-shots", False))

    def test_a_crate_brings_those_built_on_it(self):
        self.assertEqual(need("crates/levi/src/lib.rs")["tests"], "-p levi -p yeager")
        self.assertFalse(need("crates/levi/src/lib.rs")["dns"])
        self.assertEqual(need("crates/common/src/lib.rs")["tests"], "-p common -p erwin -p hange -p levi -p yeager")

    def test_what_resolves_names_is_tried_on_windows(self):
        for path in ("crates/hange/src/lib.rs", "crates/erwin/src/lib.rs", "crates/common/src/lib.rs", "crates/app/src/main.rs", "crates/app/src/new.rs"):
            self.assertTrue(need(path)["dns"], path)
        self.assertEqual(need("tools/check-windows-dns.ps1"), {"tests": "", "dns": True, "audit": False, "installer": False})

    def test_dependencies_need_everything(self):
        self.assertEqual(need("Cargo.lock"), {"tests": "--workspace", "dns": True, "audit": True, "installer": False})
        self.assertEqual(need("rust-toolchain.toml")["tests"], "--workspace")

    def test_a_library_needs_the_crates_that_have_it(self):
        lock = "version = 4\n"
        for name, version, source, uses in (("hange", "1", "", ["dns-lib"]), ("yeager", "1", "", ["hange", "kit"]), ("levi", "1", "", []),
                                            ("kit", "{kit}", "r", ["draw 2.0"]), ("draw", "1.0", "r", []), ("draw", "2.0", "r", []), ("dns-lib", "{dns}", "r", ["draw 1.0"])):
            lock += f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n' + (f'source = "{source}"\n' if source else "")
            lock += "dependencies = [\n" + "".join(f' "{u}",\n' for u in uses) + "]\n" if uses else ""
        old, kit, dns = (lock.replace("{kit}", k).replace("{dns}", d) for k, d in (("0.17", "3"), ("0.19", "3"), ("0.17", "4")))
        self.assertEqual(ci_scope.touched(old, old), set())
        self.assertEqual(ci_scope.touched(old, kit), {"yeager"})
        self.assertEqual(ci_scope.touched(old, dns), {"hange", "yeager"})
        self.assertEqual(ci_scope.scope(["Cargo.lock", "crates/app/Cargo.toml"], {"yeager", "yeager-shots"}),
                         {"tests": "-p yeager -p yeager-shots", "dns": False, "audit": True, "installer": False})
        self.assertTrue(ci_scope.scope(["Cargo.lock"], {"hange", "yeager"})["dns"])

    def test_cino_ui_is_the_windows_alone(self):
        with open(os.path.join(HERE, "..", "Cargo.lock"), encoding="utf-8") as f:
            found = ci_scope.contents(f.read())
        have = {crate for crate, libraries in found.items() if any(name in ("cino-ui", "slint") for name, _, _ in libraries)}
        self.assertEqual(have, {"yeager", "yeager-shots"})
        self.assertIn("hickory-proto", {name for name, _, _ in found["hange"]})

    def test_the_unknown_needs_everything(self):
        for path in ("crates/new/src/lib.rs", "assets/new/a.bin", "something", ".github/workflows/ci.yml"):
            self.assertEqual((need(path)["tests"], need(path)["dns"]), ("--workspace", True), path)

    def test_the_installer(self):
        self.assertEqual(need("installer/setup.iss"), {"tests": "", "dns": False, "audit": False, "installer": True})

    def test_a_version_number_is_no_change(self):
        for path, line in (
            ("Cargo.toml", '[workspace.package]\nversion = "{}"\nedition = "2024"\n\n[workspace.dependencies]\nserde = {{ version = "1.0" }}\n'),
            ("Cargo.lock", 'version = 4\n\n[[package]]\nname = "yeager"\nversion = "{}"\n\n[[package]]\nname = "zip"\nversion = "2.0"\nsource = "registry"\n'),
            ("installer/setup.iss", ';   iscc /DAppVersion={0} installer\\setup.iss\n  #define AppVersion "{0}"\nAppId=1\n'),
        ):
            one, two = (ci_scope.without_version(path, line.format(v)) for v in ("1.9.1", "1.10.0"))
            self.assertEqual(one, two, path)
        for path, old, new in (
            ("Cargo.toml", "features = []", 'features = ["std"]'), ("Cargo.lock", 'version = "2.0"', 'version = "2.1"'), ("installer/setup.iss", "AppId=1", "AppId=2")):
            text = {"Cargo.toml": '[workspace.package]\nversion = "1.9.1"\n[workspace.dependencies]\nserde = { version = "1.0", features = [] }\n',
                    "Cargo.lock": '[[package]]\nname = "zip"\nversion = "2.0"\nsource = "registry"\n', "installer/setup.iss": "AppId=1\n"}[path]
            self.assertNotEqual(ci_scope.without_version(path, text), ci_scope.without_version(path, text.replace(old, new)), path)

    def test_what_is_built_in_from_outside_is_known(self):
        root = os.path.join(HERE, "..", "crates")
        for place, _, names in os.walk(root):
            crate = os.path.relpath(place, root).split(os.sep)[0]
            for name in names:
                if name.endswith((".rs", ".slint")):
                    with open(os.path.join(place, name), encoding="utf-8") as f:
                        for path in re.findall(r'(?:include_\w+!|@image-url)\("(?:\.\./){3}((?!crates/)[^"]+)"', f.read()):
                            found = next((c for start, c in ci_scope.EMBEDDED.items() if path.startswith(start)), None)
                            self.assertEqual(found, crate, f"{name} takes in {path}")

    def test_the_list_of_crates_is_complete(self):
        """Every crate is listed, and with all those that depend on it."""
        root = os.path.join(HERE, "..", "crates")
        crates = [c for c in os.listdir(root) if c != "icu-segmenter-data"]
        self.assertEqual(sorted(crates), sorted(ci_scope.BUILT_ON))
        for user in crates:
            with open(os.path.join(root, user, "Cargo.toml"), encoding="utf-8") as f:
                text = f.read()
            name = re.search(r'(?m)^name = "([^"]+)"', text)[1]
            for used in crates:
                if used == user or re.search(rf"(?m)^{used}(\.workspace| = )", text):
                    self.assertIn(name, ci_scope.BUILT_ON[used], f"{user} is built on {used}")


if __name__ == "__main__":
    unittest.main()
