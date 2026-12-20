#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fixture suite for tools/release_assets.py.

The case that matters is the negative one: a published release whose asset
list is missing the stable `yeager-setup.exe` must fail the check, even
though the versioned installer is there. Positive cases pin the shape of
the v1.7.0 asset list (the release the permalink was first backfilled on).
Uses in-memory and temp-directory fixtures; never touches a host.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import release_assets

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "release.yml")
VERSION = "1.7.0"
TAG = "v1.7.0"
SETUP = "Yeager-Setup-1.7.0.exe"
SAME = "7184ce4265053864a6e6b4c21c5842ec0fbe13562cadd4676f5c390fa3f81795"
OTHER = "ac81e40aeaf20567fbd8fe463ce8ca29cc38316a70ba1eb2d4a10069759a7a90"


def asset(name, digest=SAME, size=8331096):
    return {"name": name, "digest": digest, "size": size}


def shipped(version=VERSION):
    """The asset list of a correct release, in the live v1.7.0 shape."""
    return [
        asset("LICENSE", "bb70da1a65bf227deed8b8b3ad8b839370cafb467458b602a819e64354148f63", 4800),
        asset("SHA256SUMS.txt", "04a724cab28e828cf7f2cb408eae86bc930f3df34cc327f96c4db1306d70b6e2", 262),
        asset("THIRD-PARTY-NOTICES.md", "835b39f4896c16d26e0095cf1dbc3081f9125acadaa0404935f9cf58f069dcab", 13075),
        asset("virustotal-v1.7.0.json", "765c3a6ed5d2fa4e703dbbd32f190578fda77b3bfd6b5efaf60c47b049a6f8ad", 1403),
        asset("Yeager-1.7.0-portable-x64.zip", OTHER, 8701184),
        asset(SETUP, SAME, 8331096),
        asset("yeager-setup.exe", SAME, 8331096),
        asset("yeager.exe", "5b6f0340b14b494f42851442e3b617a036be3fcee296943c2a86fb2482c079ad", 19804904),
    ]


class RequiredNamesTests(unittest.TestCase):
    def test_names_come_from_the_version(self):
        self.assertEqual(
            release_assets.required_names("1.8.0"),
            ("Yeager-Setup-1.8.0.exe", "yeager-setup.exe", "yeager.exe",
             "Yeager-1.8.0-portable-x64.zip", "SHA256SUMS.txt"))

    def test_stable_name_is_lowercase_and_exact(self):
        self.assertEqual(release_assets.STABLE_SETUP, "yeager-setup.exe")


class CheckAssetsTests(unittest.TestCase):
    def test_shipped_release_passes(self):
        failures, _notes = release_assets.check_assets(shipped(), VERSION)
        self.assertEqual(failures, [])

    def test_extra_assets_are_allowed(self):
        assets = shipped() + [asset("docs-notes.md", OTHER, 12)]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(failures, [])

    def test_missing_permalink_fails(self):
        """The defect class: the release carries only the versioned name."""
        assets = [a for a in shipped() if a["name"] != "yeager-setup.exe"]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("asset list is missing yeager-setup.exe", failures[0])

    def test_empty_asset_list_names_every_required_file(self):
        failures, _notes = release_assets.check_assets([], VERSION)
        self.assertEqual(len(failures), len(release_assets.required_names(VERSION)))
        for name in release_assets.required_names(VERSION):
            self.assertTrue(any(name in f for f in failures), name)

    def test_permalink_wrong_case_fails(self):
        assets = [dict(a, name="Yeager-Setup.exe") if a["name"] == "yeager-setup.exe" else a
                  for a in shipped()]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertTrue(any("Yeager-Setup.exe" in f and "match case exactly" in f
                            for f in failures), failures)

    def test_permalink_different_bytes_fails(self):
        assets = [dict(a, digest=OTHER) if a["name"] == "yeager-setup.exe" else a
                  for a in shipped()]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("same bytes", failures[0])

    def test_digest_prefix_and_case_are_normalised(self):
        assets = [dict(a, digest="SHA256:" + SAME.upper())
                  if a["name"] in ("yeager-setup.exe", SETUP) else a
                  for a in shipped()]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(failures, [])

    def test_size_fallback_accepts_equal_sizes(self):
        assets = [dict(a, digest=None) if a["name"] in ("yeager-setup.exe", SETUP)
                  else a for a in shipped()]
        failures, notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(failures, [])
        self.assertTrue(any("byte size only" in n for n in notes), notes)

    def test_size_fallback_catches_different_sizes(self):
        assets = []
        for a in shipped():
            if a["name"] == "yeager-setup.exe":
                assets.append(dict(a, digest=None, size=a["size"] - 1))
            elif a["name"] == SETUP:
                assets.append(dict(a, digest=None))
            else:
                assets.append(a)
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("sizes differ", failures[0])

    def test_names_only_without_digest_or_size(self):
        assets = [{"name": a["name"]} for a in shipped()]
        failures, notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(failures, [])
        self.assertTrue(any("checked names only" in n for n in notes), notes)

    def test_blank_and_duplicate_names_are_ignored(self):
        assets = shipped() + [{"name": "  "}, {"name": ""}, {"name": SETUP}]
        failures, _notes = release_assets.check_assets(assets, VERSION)
        self.assertEqual(failures, [])

    def test_version_without_permalink_shape_is_caught_on_other_versions(self):
        """A 1.8.0 list must be judged against 1.8.0 names, not 1.7.0 ones."""
        assets = [dict(a, name=a["name"].replace("1.7.0", "1.8.0")) for a in shipped()]
        failures, _notes = release_assets.check_assets(assets, "1.8.0")
        self.assertEqual(failures, [])
        stale = [a for a in shipped() if a["name"] != "yeager-setup.exe"]
        stale = [dict(a, name=a["name"].replace("1.7.0", "1.8.0")) for a in stale]
        failures, _notes = release_assets.check_assets(stale, "1.8.0")
        self.assertEqual(len(failures), 1, failures)


class CheckDistTests(unittest.TestCase):
    def make_dist(self, permalink=True, identical=True):
        """A dist directory shaped like the release workflow's output."""
        tmp = tempfile.TemporaryDirectory(prefix="yeager-dist-")
        self.addCleanup(tmp.cleanup)
        dist = tmp.name
        payload = b"installer-bytes"
        files = {
            "yeager.exe": b"exe-bytes",
            "Yeager-1.7.0-portable-x64.zip": b"zip-bytes",
            "SHA256SUMS.txt": b"sums",
            SETUP: payload,
            # extras the check must ignore: a notes file, a near-miss name
            "release-notes.md": b"notes",
            "yeager-setup.exe.bak": b"stale-bytes",
        }
        if permalink:
            files["yeager-setup.exe"] = payload if identical else b"other-bytes"
        for name, data in files.items():
            with open(os.path.join(dist, name), "wb") as handle:
                handle.write(data)
        os.mkdir(os.path.join(dist, "licenses"))
        return dist

    def run_check(self, dist):
        return release_assets.main(["check-dist", "--dist", dist,
                                    "--version", VERSION])

    def test_dist_with_identical_permalink_passes(self):
        self.assertEqual(self.run_check(self.make_dist()), 0)

    def test_dist_without_permalink_fails(self):
        self.assertEqual(self.run_check(self.make_dist(permalink=False)), 1)

    def test_dist_with_different_permalink_bytes_fails(self):
        self.assertEqual(self.run_check(self.make_dist(identical=False)), 1)

    def test_missing_dist_directory_is_a_transport_error(self):
        tmp = tempfile.TemporaryDirectory(prefix="yeager-nodist-")
        self.addCleanup(tmp.cleanup)
        self.assertEqual(self.run_check(os.path.join(tmp.name, "nope")), 2)


class WorkflowContractTests(unittest.TestCase):
    """The release workflow must keep attaching and keep checking."""

    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, "rb") as handle:
            cls.text = handle.read().decode("utf-8")

    def test_permalink_is_published(self):
        self.assertIn("dist/yeager-setup.exe", self.text)

    def test_permalink_is_signed_before_copy(self):
        """The copy must happen after signing, never from an unsigned build."""
        sign = self.text.index("Build and sign installer")
        copy = self.text.index("yeager-setup.exe", sign)
        publish = self.text.index("Publish GitHub release")
        self.assertLess(copy, publish)

    def test_both_checks_run(self):
        self.assertIn("release_assets.py check-dist", self.text)
        self.assertIn("release_assets.py check-host", self.text)

    def test_ci_runs_this_fixture_suite(self):
        with open(os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml"),
                  "rb") as handle:
            ci = handle.read().decode("utf-8")
        self.assertIn("test_release_assets.py", ci)


if __name__ == "__main__":
    unittest.main(verbosity=2)
