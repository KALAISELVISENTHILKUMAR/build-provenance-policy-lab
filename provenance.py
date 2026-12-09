"""Offline, synthetic build provenance and key-rotation policy demo."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys

STAGES = ("build", "test", "approval")
FIELDS = {"stage", "producer", "key_id", "artifact_sha256", "issued_at", "previous", "result"}
HEX = re.compile("[0-9a-f]{64}")
IDENT = re.compile("[a-z][a-z0-9_-]{0,63}")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def read_json(path):
    def pairs(rows):
        obj = {}
        for key, value in rows:
            require(key not in obj, f"duplicate key {key}")
            obj[key] = value
        return obj
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=pairs)


def at(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value),
            "timestamp must be YYYY-MM-DDTHH:MM:SSZ")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def artifact_digest(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def normalize_policy(policy):
    require(isinstance(policy, dict) and set(policy) == {"schema", "stage_producers",
            "max_age_seconds", "keys"} and type(policy["schema"]) is int and policy["schema"] == 1,
            "invalid policy schema")
    producers, age, keys = policy["stage_producers"], policy["max_age_seconds"], policy["keys"]
    require(isinstance(producers, dict) and set(producers) == set(STAGES) and
            all(isinstance(p, str) and IDENT.fullmatch(p) for p in producers.values()) and
            len(set(producers.values())) == len(STAGES), "each stage needs a distinct producer")
    require(type(age) is int and 1 <= age <= 31 * 86400, "invalid freshness interval")
    require(isinstance(keys, dict) and keys, "trusted demo key registry required")
    secrets = set()
    for kid, key in keys.items():
        require(IDENT.fullmatch(kid) and isinstance(key, dict) and set(key) ==
                {"producer", "demo_key", "valid_from", "valid_until", "revoked_at"},
                f"invalid key record: {kid}")
        require(isinstance(key["demo_key"], str) and key["demo_key"].startswith("DEMO-ONLY-") and
                len(key["demo_key"]) >= 24, "requires a visibly synthetic HMAC key")
        require(key["demo_key"] not in secrets, "do not reuse key material across key IDs")
        secrets.add(key["demo_key"])
        start, end = at(key["valid_from"]), at(key["valid_until"])
        require(start < end, f"invalid validity window: {kid}")
        if key["revoked_at"] is not None:
            at(key["revoked_at"])
        require(isinstance(key["producer"], str) and key["producer"] in producers.values(),
                f"unknown key producer: {kid}")
    require(set(k["producer"] for k in keys.values()) == set(producers.values()),
            "each stage producer needs a registered key")
    return policy


def sign(statement, key):
    return hmac.new(key["demo_key"].encode(), canonical(statement), hashlib.sha256).hexdigest()


def seal(policy, plan, digest):
    require(isinstance(plan, list) and len(plan) == len(STAGES), "three statements required")
    result, previous = [], None
    for stage, step in zip(STAGES, plan):
        require(isinstance(step, dict) and set(step) == {"stage", "key_id", "issued_at", "result"},
                "invalid statement plan")
        require(step["stage"] == stage and isinstance(step["key_id"], str) and
                step["key_id"] in policy["keys"], "invalid stage or key ID")
        require(step["result"] in ("pass", "deny"), "result must be pass or deny")
        at(step["issued_at"])
        key = policy["keys"][step["key_id"]]
        statement = {**step, "producer": key["producer"], "artifact_sha256": digest,
                     "previous": previous}
        envelope = {"statement": statement, "hmac_sha256": sign(statement, key)}
        result.append(envelope)
        previous = hashlib.sha256(canonical(envelope)).hexdigest()
    return {"schema": 1, "attestations": result}


def verify(policy, bundle, artifact, as_of):
    require(isinstance(bundle, dict) and set(bundle) == {"schema", "attestations"} and
            type(bundle["schema"]) is int and bundle["schema"] == 1 and
            isinstance(bundle["attestations"], list) and len(bundle["attestations"]) == len(STAGES),
            "expected three ordered attestations")
    findings, evidence, prior_hash, prior_time = [], [], None, None
    for stage, envelope in zip(STAGES, bundle["attestations"]):
        def fail(code):
            findings.append({"stage": stage, "code": code})

        require(isinstance(envelope, dict) and set(envelope) == {"statement", "hmac_sha256"},
                "malformed envelope")
        statement, mac = envelope["statement"], envelope["hmac_sha256"]
        require(isinstance(statement, dict) and set(statement) == FIELDS and isinstance(mac, str)
                and HEX.fullmatch(mac), "malformed statement or HMAC")
        producer, kid, digest = (statement[k] for k in ("producer", "key_id", "artifact_sha256"))
        predecessor = statement["previous"]
        require(all(isinstance(p, str) and IDENT.fullmatch(p) for p in (producer, kid)) and
                isinstance(digest, str) and HEX.fullmatch(digest) and
                (predecessor is None or (isinstance(predecessor, str) and HEX.fullmatch(predecessor))),
                "malformed producer, key ID, digest, or chain link")
        require(statement["stage"] in STAGES and statement["result"] in ("pass", "deny"),
                "invalid stage or result")
        issued = at(statement["issued_at"])
        if predecessor != prior_hash:
            fail("chain-link-mismatch")
        if statement["stage"] != stage:
            fail("stage-order")
        if producer != policy["stage_producers"][stage]:
            fail("wrong-producer-for-stage")
        if digest != artifact:
            fail("artifact-digest-mismatch")
        if issued > as_of:
            fail("future-attestation")
        elif (as_of - issued).total_seconds() > policy["max_age_seconds"]:
            fail("stale-attestation")
        if prior_time is not None and issued <= prior_time:
            fail("non-increasing-stage-time")
        if statement["result"] != "pass":
            fail("approval-denied" if stage == "approval" else "stage-not-passed")
        key = policy["keys"].get(kid)
        status = "unregistered"
        if key is None:
            fail("unknown-key")
        else:
            status = "active" if at(key["valid_from"]) <= as_of < at(key["valid_until"]) else "outside-active-window-now"
            if key["producer"] != producer:
                fail("signer-key-owner-mismatch")
            if not hmac.compare_digest(sign(statement, key), mac):
                fail("signature-mismatch")
            if not at(key["valid_from"]) <= issued < at(key["valid_until"]):
                fail("key-outside-issuance-window")
            if key["revoked_at"] is not None and at(key["revoked_at"]) <= as_of:
                status = "revoked"
                fail("key-revoked")
        evidence.append({"stage": stage, "producer": producer, "key_id": kid,
                         "key_status_at_evaluation": status, "issued_at": statement["issued_at"]})
        prior_hash, prior_time = hashlib.sha256(canonical(envelope)).hexdigest(), issued
    return {"decision": "deny" if findings else "allow", "findings": findings, "trust_evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for op in ("seal", "verify"):
        action = sub.add_parser(op)
        action.add_argument("policy")
        action.add_argument("input")
        action.add_argument("--artifact", required=True)
        if op == "verify":
            action.add_argument("--as-of", required=True)
    args = parser.parse_args()
    try:
        policy = normalize_policy(read_json(args.policy))
        digest, raw = artifact_digest(args.artifact), read_json(args.input)
        out = seal(policy, raw, digest) if args.command == "seal" else verify(
            policy, raw, digest, at(args.as_of))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Invalid lab input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return int(out.get("decision") == "deny")


if __name__ == "__main__":
    sys.exit(main())
