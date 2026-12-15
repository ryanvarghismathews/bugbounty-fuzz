"""scanner.common.is_test_like: folders of test, fixture or teaching code never open lead Issues."""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import is_test_like  # noqa: E402


class TestPaths(unittest.TestCase):
    def test_test_like(self):
        for p in ("stubs/integration_test/fixture_source/integration_test/functools.py",   # Pysa, #213/#214
                  "documentation/deliberately_vulnerable_flask_app/app.py",                # Pysa, #215/#216
                  "a/integration-tests/x.py", "a/integrationtests/x.py", "pkg/testdata/k.pem",
                  "x/test-data/y.json", "x/fixture_data/y.json", "tests/a.py", "src/foo_test.py",
                  "web/app.test.js", "test_server.py", "examples/demo.py", "third_party/lib/a.py",
                  "deliberately-vulnerable-app/main.py", "Docs\\guide\\a.py"):
            self.assertTrue(is_test_like(p), p)

    def test_real_code(self):
        for p in ("src/integration.py", "documentation.py", "lib/fixture.py", "src/server/app.py",
                  "src/vulnerable/app.py", "apps/integration/server.py", "tools/fixtures_loader.py",
                  "requirements.txt", ".github/workflows/ci.yml", "contest/main.py", "latest/x.py"):
            self.assertFalse(is_test_like(p), p)


if __name__ == "__main__":
    unittest.main()
