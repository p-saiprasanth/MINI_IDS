"""Exercise offline IDS against synthetic logs; no live systems or credentials."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class IDSTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.exe = self.path / "mini_ids"
        source = Path(__file__).resolve().parents[1] / "main.cpp"
        subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                        str(source), "-o", str(self.exe)], check=True)

    def run_app(self, lines=None, args=None, expected=0):
        if lines is not None:
            (self.path / "logs.txt").write_bytes(lines)
        p = subprocess.run([str(self.exe)] + (args or []), cwd=self.path,
                           capture_output=True, timeout=5)
        self.assertEqual(p.returncode, expected, p.stderr)
        return p.stdout.decode(errors="replace")

    def test_per_ip_thresholds_and_unknown_sources(self):
        out = self.run_app(
            b"event IP=192.0.2.1 Failed login\n"
            b"event IP=192.0.2.2 Failed login\n"
            b"event IP=192.0.2.1 Failed login\n"
            b"event IP=192.0.2.1 Failed login\n"
            b"event Failed login\n" * 1 +
            b"event Failed login\n" * 3)
        self.assertEqual(out.count("Brute Force Attack Detected"), 1)
        self.assertIn("Brute Force Attack Detected from IP: 192.0.2.1", out)
        self.assertNotIn("Brute Force Attack Detected from IP: Unknown", out)

    def test_non_ascii_and_pattern_match(self):
        out = self.run_app("café event IP=192.0.2.7 shutdown\n".encode())
        self.assertIn("Suspicious Activity Detected from IP: 192.0.2.7", out)

    def test_batch_boundary_retains_counts(self):
        data = b"event IP=192.0.2.8 Failed login\n" + b"normal message\n" * 256
        data += b"event IP=192.0.2.8 Failed login\n" * 2
        out = self.run_app(data)
        self.assertEqual(out.count("Brute Force Attack Detected"), 1)

    def test_missing_file_and_argument(self):
        self.run_app(expected=1)
        self.run_app(args=["a", "b"], expected=2)
        (self.path / "custom.txt").write_text("normal entry\n")
        self.assertIn("IDS SCAN COMPLETED", self.run_app(args=["custom.txt"]))


if __name__ == "__main__":
    unittest.main()
