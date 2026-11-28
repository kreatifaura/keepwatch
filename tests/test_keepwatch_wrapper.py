import contextlib
import io
import subprocess
import sys
import unittest

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO / "src"))

import keepwatch


class TestProductionWrapper(unittest.TestCase):

    def test_shell_syntax(self):
        result = subprocess.run(
            ["/bin/sh", "-n", str(REPO / "bin/keepwatch")],
            capture_output=True,
        )

        self.assertEqual(result.returncode, 0)

    def test_python_source_compiles(self):
        source = (REPO / "bin/keepwatch").read_text()
        start = source.index("-c '") + 4
        end = source.rindex("' \"$@\"")

        compile(source[start:end], "wrapper", "exec")

    def test_abbreviated_root_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                keepwatch.main(["health", "--roo", "/tmp"])

        self.assertEqual(error.exception.code, 2)

    def test_abbreviated_config_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                keepwatch.main(["credentials", "--conf", "/tmp"])

        self.assertEqual(error.exception.code, 2)

    def test_development_root_supported(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = keepwatch.main([
                "outbox",
                "--root", "/nonexistent",
                "--json",
            ])

        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
