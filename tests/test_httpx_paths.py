#!/usr/bin/env python3
"""httpx.py resolves its paths from the repository instead of hardcoded hosts."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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

    def test_defaults_are_repo_data_and_opt_response(self):
        base, data, output = self.load()
        self.assertEqual(base, ROOT)
        self.assertEqual(data, ROOT / "data")
        self.assertEqual(output, Path("/opt/response"))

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


class HttpxLaunchFailureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("subenum_httpx", SCRIPT)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_launch_failure_markers_are_detected(self):
        for marker in self.module.LAUNCH_FAILURE_MARKERS:
            with self.subTest(marker=marker):
                error = RuntimeError(f"BrowserType.launch: {marker}")
                self.assertTrue(self.module.is_browser_launch_failure(error))
        self.assertFalse(self.module.is_browser_launch_failure(RuntimeError("Timeout 30000ms exceeded")))

    def test_failure_detail_prefers_the_loader_error(self):
        message = (
            "BrowserType.launch: Target page, context or browser has been closed\n"
            "Browser logs:\n"
            "<launching> /root/.cache/ms-playwright/chromium_headless_shell/chrome-headless-shell --headless\n"
            "[pid=1][err] /root/.cache/ms-playwright/chromium_headless_shell/chrome-headless-shell: "
            "error while loading shared libraries: libatk-1.0.so.0: cannot open shared object file\n"
        )
        detail = self.module.browser_failure_detail(RuntimeError(message))
        self.assertIn("libatk-1.0.so.0", detail)

    def test_late_response_events_fall_back_to_goto_result(self):
        class FakeResponse:
            url = "http://example.test/"
            status = 200
            headers = {"content-type": "text/html"}
            request = object()

            def text(self):
                return "<html>ok</html>"

        captured = []
        self.module.record_main_response(captured, FakeResponse())
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["url"], "http://example.test/")
        self.assertEqual(captured[0]["status"], 200)
        self.assertEqual(captured[0]["body"], "<html>ok</html>")

        # An already-captured document must not be duplicated.
        self.module.record_main_response(captured, FakeResponse())
        self.assertEqual(len(captured), 1)

        # A failed navigation passes None and adds nothing.
        self.module.record_main_response(captured, None)
        self.assertEqual(len(captured), 1)

    def test_main_aborts_with_install_hint_instead_of_failing_every_host(self):
        module = self.module
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            (data / "a.example.txt.all").write_text("a.example\n")
            (data / "b.example.txt.all").write_text("b.example\n")
            output = Path(tmp) / "response"

            original = (module.DATA_DIR, module.OUTPUT_DIR, module.capture_with_browser)
            module.DATA_DIR, module.OUTPUT_DIR = data, output

            def fail_launch(*_args, **_kwargs):
                raise module.BrowserLaunchError("simulated launch failure")

            module.capture_with_browser = fail_launch
            stream = io.StringIO()
            try:
                with contextlib.redirect_stdout(stream):
                    with self.assertRaises(SystemExit) as raised:
                        module.main()
            finally:
                module.DATA_DIR, module.OUTPUT_DIR, module.capture_with_browser = original

            self.assertEqual(raised.exception.code, 2)
            text = stream.getvalue()
            self.assertIn("Chromium could not be started", text)
            self.assertIn("playwright install --with-deps chromium", text)
            self.assertIn("not retried", text)
            # Remaining target files must not be attempted after a launch failure.
            self.assertNotIn("b.example.txt.all", text)


if __name__ == "__main__":
    unittest.main()
