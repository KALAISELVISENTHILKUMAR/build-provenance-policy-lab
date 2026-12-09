"""Replay named evidence and trust-policy cases with public lab fixture data."""
from copy import deepcopy
import json
from pathlib import Path

from provenance import artifact_digest, at, normalize_policy, read_json, seal, verify

ROOT = Path(__file__).resolve().parent


def matrix():
    policy = normalize_policy(read_json(ROOT / "policy.json"))
    plan = read_json(ROOT / "plan.json")
    digest = artifact_digest(ROOT / "artifact.txt")
    now = at("2026-06-05T12:10:00Z")
    good = seal(policy, plan, digest)
    yield "valid-new-key", verify(policy, good, digest, now)

    old = deepcopy(plan)
    old[0]["key_id"] = "builder-old"
    old_bundle = seal(policy, old, digest)
    yield "valid-previous-key-after-retirement", verify(policy, old_bundle, digest, now)

    revoked = deepcopy(policy)
    revoked["keys"]["builder-old"]["revoked_at"] = "2026-06-05T12:09:00Z"
    yield "revoked-previous-key", verify(normalize_policy(revoked), old_bundle, digest, now)

    approval = deepcopy(plan)
    approval[-1]["result"] = "deny"
    yield "approval-denied", verify(policy, seal(policy, approval, digest), digest, now)

    wrong = deepcopy(plan)
    wrong[1]["key_id"] = "reviewer-key"
    yield "valid-hmac-wrong-producer", verify(policy, seal(policy, wrong, digest), digest, now)

    yield "changed-artifact-digest", verify(policy, good, "a" * 64, now)
    yield "stale-evidence", verify(policy, good, digest, at("2026-06-05T13:10:00Z"))

    edited = deepcopy(good)
    edited["attestations"][0]["hmac_sha256"] = "a" * 64
    yield "edited-envelope", verify(policy, edited, digest, now)


if __name__ == "__main__":
    print(json.dumps({name: report for name, report in matrix()}, indent=2, sort_keys=True))
