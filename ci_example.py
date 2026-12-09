"""Exercise a live local CI verifier while its input files change."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from provenance import artifact_digest, normalize_policy, read_json, seal


def atomic_write(path, data):
    staged = path.with_suffix(path.suffix + ".next")
    staged.write_bytes(data)
    staged.replace(path)


def replay():
    home = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for name in ("policy.json", "bundle.json", "artifact.txt"):
            shutil.copyfile(home / name, root / name)
        cmd = [sys.executable, str(home / "ci_stream.py"), str(root / "policy.json"), "--root",
               str(root), "--as-of", "2026-06-05T12:10:00Z"]
        with subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            def send(rid, expected):
                proc.stdin.write(json.dumps({"request_id": rid, "bundle": "bundle.json",
                                             "artifact": "artifact.txt"}) + "\n")
                proc.stdin.flush()
                report = json.loads(proc.stdout.readline())
                if report.get("request_id") != rid or report.get("decision") != expected:
                    raise RuntimeError(f"unexpected CI verifier response: {report}")
                print(json.dumps(report, sort_keys=True))

            send("committed-approval", "allow")
            atomic_write(root / "artifact.txt", b"local artifact rebuilt with different real bytes\n")
            send("old-bundle-new-bytes", "deny")
            new_bundle = seal(normalize_policy(read_json(root / "policy.json")), read_json(home / "plan.json"),
                              artifact_digest(root / "artifact.txt"))
            atomic_write(root / "bundle.json", (json.dumps(new_bundle, sort_keys=True)+"\n").encode("utf-8"))
            send("rebuilt-and-reattested", "allow")
            proc.stdin.close()
            if proc.wait(timeout=5) != 1:
                raise RuntimeError("expected aggregate deny after one blocked request")


if __name__ == "__main__":
    replay()
