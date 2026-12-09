import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from ci_example import atomic_write

ROOT = Path(__file__).resolve().parent
BASE_EVENT = {"request_id": "one", "bundle": "bundle.json", "artifact": "artifact.txt"}


class StreamTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in ("policy.json", "bundle.json", "artifact.txt"):
            shutil.copyfile(ROOT / name, self.root / name)
        self.cmd = [sys.executable, str(ROOT / "ci_stream.py"), str(self.root / "policy.json"),
                    "--root", str(self.root), "--as-of", "2026-06-05T12:10:00Z"]

    def batch(self, *events):
        data = "".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in events)
        p = subprocess.run(self.cmd, text=True, input=data, capture_output=True, timeout=10)
        return p.returncode, [json.loads(row) for row in p.stdout.splitlines()]

    def test_running_example_observes_changed_real_artifact_and_bundle(self):
        p = subprocess.run([sys.executable, str(ROOT / "ci_example.py")], text=True,
                           capture_output=True, timeout=10, check=True)
        a, b, c = [json.loads(row) for row in p.stdout.splitlines()]
        self.assertEqual([row["decision"] for row in (a, b, c)], ["allow", "deny", "allow"])
        self.assertNotEqual(a["artifact_sha256"], b["artifact_sha256"])
        self.assertEqual(c["artifact_sha256"], b["artifact_sha256"])
        self.assertIn("artifact-digest-mismatch", [item["code"] for item in b["findings"]])

    def test_bad_request_does_not_swallow_the_next_one(self):
        code, reads = self.batch('{"request_id": "missing-fields"}', BASE_EVENT,
                                 '{"request_id":"dup","request_id":"again"}',
                                 {**BASE_EVENT, "request_id": "other"})
        self.assertEqual(code, 2)
        self.assertEqual([x["decision"] for x in reads], ["invalid", "allow", "invalid", "allow"])

    def test_missing_inputs_and_duplicate_ids_invalid(self):
        code, reads = self.batch(BASE_EVENT, BASE_EVENT,
                                 {**BASE_EVENT, "request_id": "missing", "artifact": "not-here"})
        self.assertEqual(code, 2)
        self.assertEqual([x["decision"] for x in reads], ["allow", "invalid", "invalid"])

    def test_workspace_escape_and_symlink_rejected(self):
        path = self.root / "shortcut.txt"
        try:
            path.symlink_to(ROOT / "artifact.txt")
        except (NotImplementedError, OSError):
            self.skipTest("this account cannot create symlinks")
        code, reads = self.batch({**BASE_EVENT, "artifact": "../artifact.txt"},
                                 {**BASE_EVENT, "artifact": "shortcut.txt", "request_id": "second"})
        self.assertEqual(code, 2)
        self.assertIn("outside workspace", reads[0]["error"])
        self.assertIn("symlink", reads[1]["error"])

    def test_live_policy_reload_applies_revocation(self):
        with subprocess.Popen(self.cmd, text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as proc:
            def emit(request):
                proc.stdin.write(json.dumps(request) + "\n")
                proc.stdin.flush()
                return json.loads(proc.stdout.readline())

            allowed = emit(BASE_EVENT)
            self.assertEqual(allowed["decision"], "allow")
            policy = json.loads((self.root / "policy.json").read_text())
            policy["keys"]["builder-new"]["revoked_at"] = "2026-06-05T12:09:00Z"
            atomic_write(self.root / "policy.json", json.dumps(policy).encode())
            denied = emit({**BASE_EVENT, "request_id": "after"})
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=5), 1)
        self.assertEqual(denied["decision"], "deny")
        self.assertNotEqual(allowed["policy_sha256"], denied["policy_sha256"])
        self.assertIn("key-revoked", [x["code"] for x in denied["findings"]])

    def test_oversize_request_flushed_to_newline_only(self):
        code, reads = self.batch("X" * 12000, BASE_EVENT)
        self.assertEqual(code, 2)
        self.assertEqual([x["decision"] for x in reads], ["invalid", "allow"])

    def test_empty_stream_does_not_produce_success(self):
        code, reads = self.batch()
        self.assertEqual(code, 2)
        self.assertEqual(reads[0]["decision"], "invalid")


if __name__ == "__main__":
    unittest.main()
