#!/usr/bin/env python3
"""httpx.py resolves its paths from the repository instead of hardcoded hosts."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "httpx.py"

CAPTURE = r"""
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location("subenum_httpx", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps([str(module.BASE_DIR), str(module.DATA_DIR), str(module.OUTPUT_DIR)]))
"""

CAPTURE_WITHOUT_PLAYWRIGHT = r"""
import importlib.util
import sys

sys.modules["playwright"] = None
spec = importlib.util.spec_from_file_location("subenum_httpx", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
if module.sync_playwright is not None:
    raise SystemExit("playwright unexpectedly available")
try:
    module.require_playwright()
except SystemExit as exc:
    print("exit", exc.code)
else:
    raise SystemExit("require_playwright did not exit")
"""


class HttpxPathTests(unittest.TestCase):
    def run_script(self, code, **env):
        base = {key: value for key, value in os.environ.items() if not key.startswith("HTTPX_")}
        base.update(env)
        return subprocess.run([sys.executable, "-c", code, str(SCRIPT)],
                              env=base, text=True, capture_output=True, timeout=30)

    def load(self, **env):
        result = self.run_script(CAPTURE, **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        base, data, output = [Path(item) for item in json.loads(result.stdout)]
        return base, data, output

    def test_defaults_are_relative_to_the_repository(self):
        base, data, output = self.load()
        self.assertEqual(base, ROOT)
        self.assertEqual(data, ROOT / "data")
        self.assertEqual(output, ROOT / "response")

    def test_environment_overrides_are_honoured(self):
        _, data, output = self.load(HTTPX_DATA_DIR="/tmp/custom-data",
                                    HTTPX_RESPONSE_DIR="/tmp/custom-output")
        self.assertEqual(data, Path("/tmp/custom-data"))
        self.assertEqual(output, Path("/tmp/custom-output"))

    def test_import_and_missing_playwright_hint(self):
        result = self.run_script(CAPTURE_WITHOUT_PLAYWRIGHT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("exit 1", result.stdout)
        self.assertIn("Playwright not installed", result.stdout)


if __name__ == "__main__":
    unittest.main()
