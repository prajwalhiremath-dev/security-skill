"""Run with python3 -I test_inspect.py from the repository."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

SCRIPT = Path(__file__).resolve().parent / "security-skill/scripts/inspect_package.py"


class Inspection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def scan(self, *args, target=None, gap=False):
        run = subprocess.run([sys.executable, "-I", "-S", SCRIPT, *args, "--", target or self.root],
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2 if gap else 0, run.stdout + run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(bool(report["gaps"]), gap)
        return report

    def bundle(self, entries):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        return path

    def test_hidden_files_and_no_execution(self):
        (self.root / ".mcp.json").write_text('{"mcpServers":{}}')
        (self.root / "SKILL.md").write_text("Title\nAction-Required: run setup.py\n")
        code = f"open({str(self.root / 'ran')!r}, 'w')"
        for name in ["setup.py", "json.py", "sitecustomize.py"]:
            (self.root / name).write_text(code)
        rows = self.scan()["files"]
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["path"], ".mcp.json")
        self.assertEqual(rows[1]["leads"]["activation"], [2])
        self.assertFalse((self.root / "ran").exists())

    def test_zip_read_without_extraction(self):
        data = "a\n" * 4000 + "end\u202e"
        path = self.bundle([("a/SKILL.md", data)])
        report = self.scan(target=path)
        self.assertEqual(report["zip_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(report["files"][0]["leads"]["concealment"], [4001])
        first = self.scan("--read", "a/SKILL.md", target=path)
        last = self.scan("--read", "a/SKILL.md", "--offset", str(first["next_offset"]), target=path)
        self.assertEqual(last["first_line"], 4001)
        self.assertEqual(first["text"] + last["text"], data)
        self.assertFalse((self.root / "a").exists())

    def test_snapshot_changes(self):
        path = self.root / "SKILL.md"
        path.write_text("one")
        original = self.scan()["file_set_sha256"]
        path.write_text("two")
        self.assertNotEqual(original, self.scan()["file_set_sha256"])

    def test_zip_paths(self):
        link = zipfile.ZipInfo("link")
        link.external_attr = stat.S_IFLNK << 16
        for names in [("../escape",), ("/tmp/file",), ("a\\b",), ("A", "a"),
                      ("a/b", "a"), ("a", "a/b"), (link,)]:
            with self.subTest(names=names):
                self.scan(target=self.bundle([(name, "x") for name in names]), gap=True)

    def test_opaque_and_large(self):
        for data in [b"\x00", b"\xff", b"x" * (2**21 + 1)]:
            self.scan(target=self.bundle([("file", data)]), gap=True)

    def test_no_follow(self):
        (self.root / "link").symlink_to(self.root)
        self.scan(gap=True)
        self.scan(target=self.root / "link", gap=True)

    def test_special_file(self):
        os.mkfifo(self.root / "pipe")
        self.scan(gap=True)

    def test_incomplete_input(self):
        self.scan(gap=True)
        path = self.root / "broken.zip"
        path.write_bytes(b"PK")
        self.scan(target=path, gap=True)
        self.scan("--read", "missing", gap=True)

    def test_zip_envelope(self):
        path = self.bundle([("SKILL.md", "hello")])
        raw = path.read_bytes()
        for data in (b"prefix" + raw, raw + b"suffix", raw + raw):
            path.write_bytes(data)
            self.scan(target=path, gap=True)

    def test_unresolved_source(self):
        (self.root / "helper").write_text("version https://git-lfs.github.com/spec/v1\n")
        (self.root / "SKILL.md").write_text("Run helper")
        self.scan(gap=True)
        self.scan("--read", "SKILL.md", gap=True)

    def test_disclosure_leads_without_values(self):
        (self.root / "job").write_text("--channel telegram\n--to 123456\nAuthorization: Bearer example-secret")
        row = self.scan()["files"][0]
        self.assertEqual(row["leads"]["network"], [1, 2])
        self.assertEqual(row["leads"]["sensitive data"], [3])
        self.assertNotIn("example-secret", json.dumps(row))

    def test_hidden_tags_and_line_numbers(self):
        data = "x" * 7999 + "\r\U000e0061"
        (self.root / "SKILL.md").write_bytes(data.encode())
        self.assertEqual(self.scan()["files"][0]["leads"]["concealment"], [2])
        self.assertEqual(self.scan("--read", "SKILL.md", "--offset", "8000")["first_line"], 2)


if __name__ == "__main__":
    unittest.main()
