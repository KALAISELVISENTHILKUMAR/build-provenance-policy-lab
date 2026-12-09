"""Consume local CI requests as JSON Lines and stream verified evidence decisions."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

from provenance import at, canonical, normalize_policy, read_json, require, verify

REQUEST_ID = re.compile(r"[a-zA-Z0-9_.-]{1,80}")
MAX_LINE_BYTES = 8192


def inside(root, raw):
    require(isinstance(raw, str) and raw and not any(c in raw for c in ("\\", ":", "\0")),
            "expected relative ASCII-compatible workspace path")
    path = PurePosixPath(raw)
    require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == raw and raw != ".",
            "non-normalized or outside workspace path")
    node = root
    for part in path.parts:
        node /= part
        require(not node.is_symlink(), "symlink is not allowed for CI input")
    require(node.is_file(), "CI input must be an existing regular file")
    return node


def stream_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        first = os.fstat(f.fileno())
        require(stat.S_ISREG(first.st_mode), "artifact must be a regular file")
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
        last = os.fstat(f.fileno())
    current = path.stat()
    fingerprint = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    require(fingerprint(first) == fingerprint(last) == fingerprint(current),
            "artifact changed during hashing; retry after its writer finishes")
    return digest.hexdigest(), last.st_size


def clean_json(line):
    def pairs(rows):
        obj = {}
        for key, value in rows:
            require(key not in obj, f"duplicate JSON key {key}")
            obj[key] = value
        return obj
    return json.loads(line, object_pairs_hook=pairs)


def run_events(policy_path, root, as_of, input_stream, output_stream):
    worst, seen, consumed = 0, set(), False
    while line := input_stream.readline(MAX_LINE_BYTES + 1):
        consumed = True
        rid = None
        try:
            if len(line) > MAX_LINE_BYTES:
                while line and not line.endswith(b"\n"):
                    line = input_stream.readline(MAX_LINE_BYTES + 1)
                raise ValueError("request line exceeds size limit")
            request = clean_json(line.decode("utf-8"))
            require(isinstance(request, dict) and set(request) == {"request_id", "bundle", "artifact"},
                    "request must contain request_id, bundle and artifact")
            candidate = request["request_id"]
            require(isinstance(candidate, str) and REQUEST_ID.fullmatch(candidate), "invalid request ID")
            rid = candidate
            require(rid not in seen, "duplicate request ID")
            seen.add(rid)
            bundle_path, artifact_path = (inside(root, request[field]) for field in ("bundle", "artifact"))
            require(bundle_path != artifact_path, "artifact and bundle must be different inputs")
            policy = normalize_policy(read_json(policy_path))
            bundle = read_json(bundle_path)
            digest, size = stream_digest(artifact_path)
            checked = as_of or datetime.now(timezone.utc)
            decision = verify(policy, bundle, digest, checked)
            response = {"request_id": rid, "artifact_sha256": digest, "artifact_bytes": size,
                        "policy_sha256": hashlib.sha256(canonical(policy)).hexdigest(),
                        "evaluated_at": checked.isoformat(), **decision}
            worst = max(worst, int(decision["decision"] == "deny"))
        except (OSError, UnicodeError, ValueError, TypeError, KeyError) as exc:
            worst = 2
            response = {"request_id": rid, "decision": "invalid", "error": str(exc)}
        print(json.dumps(response, sort_keys=True, separators=(",", ":")), file=output_stream, flush=True)
    if not consumed:
        print('{"decision":"invalid","error":"no requests supplied","request_id":null}',
              file=output_stream, flush=True)
        return 2
    return worst


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", help="trusted local public-fixture key policy")
    parser.add_argument("--root", required=True, help="artifact and bundle workspace")
    parser.add_argument("--as-of", type=at, help="freeze evaluation time for fixture replay")
    args = parser.parse_args()
    try:
        policy_path = Path(args.policy).resolve(strict=True)
        root = Path(args.root).resolve(strict=True)
        require(root.is_dir(), "CI workspace root must be a directory")
        require(policy_path.is_file(), "policy must be an existing regular file")
        normalize_policy(read_json(policy_path))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Cannot start CI stream: {exc}", file=sys.stderr)
        return 2
    return run_events(policy_path, root, args.as_of, sys.stdin.buffer, sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
