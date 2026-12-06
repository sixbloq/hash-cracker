import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from hashcracker.algorithms import compute_hash
from hashcracker.cli import main


class CliTests(unittest.TestCase):
    def run_main(self, argv: list[str]) -> tuple[int, str]:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_identify(self):
        code, output = self.run_main(["--identify", compute_hash("md5", "x")])
        self.assertEqual(code, 0)
        self.assertIn("md5", output)

    def test_compute_match(self):
        digest = compute_hash("sha256", "secreto")
        code, output = self.run_main(["--compute", "secreto", "-a", "sha256", digest])
        self.assertEqual(code, 0)
        self.assertIn("coincide", output)

    def test_compute_mismatch(self):
        digest = compute_hash("sha256", "secreto")
        code, output = self.run_main(["--compute", "otra", "-a", "sha256", digest])
        self.assertEqual(code, 1)
        self.assertIn("no coincide", output)

    def test_dictionary_crack(self):
        digest = compute_hash("md5", "password")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("foo\npassword\nbar\n")
            path = handle.name
        self.addCleanup(Path(path).unlink)
        code, output = self.run_main(["-a", "md5", "-w", path, digest])
        self.assertEqual(code, 0)
        self.assertIn("password", output)

    def test_dictionary_not_found_exit_code(self):
        digest = compute_hash("md5", "password")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("foo\nbar\n")
            path = handle.name
        self.addCleanup(Path(path).unlink)
        code, _output = self.run_main(["-a", "md5", "-w", path, digest])
        self.assertEqual(code, 1)

    def test_json_report(self):
        digest = compute_hash("md5", "password")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("password\n")
            wordlist = handle.name
        self.addCleanup(Path(wordlist).unlink)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json_path = handle.name
        self.addCleanup(Path(json_path).unlink)

        code, _output = self.run_main(["-a", "md5", "-w", wordlist, "--json", json_path, digest])
        self.assertEqual(code, 0)
        content = Path(json_path).read_text(encoding="utf-8")
        self.assertIn('"cracked": true', content)
        self.assertIn('"password": "password"', content)


if __name__ == "__main__":
    unittest.main()
