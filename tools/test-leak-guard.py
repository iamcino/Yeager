#!/usr/bin/env python3
import importlib.util, pathlib, unittest
spec = importlib.util.spec_from_file_location(
    "leak_guard", pathlib.Path(__file__).with_name("leak-guard.py"))
leak_guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(leak_guard)

class PathRules(unittest.TestCase):
    def test_scratch_and_agent_material_refused(self):
        for p in ["THEMES-CENSUS.md", "handoff.md", "notes.txt",
                  ".agents/skills/x/SKILL.md", ".claude/settings.json",
                  "docs/note_for_agent.md", "evidence/run.md"]:
            self.assertIsNotNone(leak_guard.path_reason(p), p)
    def test_secret_material_refused_anywhere(self):
        for p in ["tools/.env", "packaging/sign.pfx", "docs/key.pem"]:
            self.assertIsNotNone(leak_guard.path_reason(p), p)
    def test_deliberate_paths_pass(self):
        self.assertIsNone(leak_guard.path_reason("README.md"))
        self.assertIsNone(leak_guard.path_reason("docs/design.md"))
        self.assertIsNone(leak_guard.path_reason("tools/.env.example"))

class ContentRules(unittest.TestCase):
    def rules(self, text, path="docs/design.md"):
        return {r for r, _ in leak_guard.content_findings(path, text)}
    def test_secrets_and_tokens(self):
        self.assertIn("private-key", self.rules("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertIn("token", self.rules("ghp_" + "A" * 24))
        self.assertIn("token", self.rules("glpat-" + "b" * 18))
    def test_private_addresses(self):
        self.assertIn("private-address", self.rules("host 100.64.1.21"))
        self.assertIn("private-address", self.rules("host 192.168.1.20"))
        self.assertNotIn("private-address", self.rules("range 100.64.0.0/10"))
        self.assertNotIn("private-address", self.rules("version 10.0.40219.1"))
        self.assertNotIn("private-address", self.rules("dns 8.8.8.8"))
    def test_user_paths_and_internal_material(self):
        self.assertIn("user-path", self.rules(r"C:\Users\Garen\Downloads"))
        self.assertIn("user-path", self.rules("/home/hatch/workspace"))
        self.assertNotIn("user-path", self.rules(r"C:\Users\Cino\Downloads"))
        self.assertIn("internal-material", self.rules("measured on garen-pc"))
        self.assertIn("internal-material", self.rules("gw post --to garen"))
        self.assertNotIn("internal-material", self.rules("measured on the PC"))

if __name__ == "__main__":
    unittest.main()
