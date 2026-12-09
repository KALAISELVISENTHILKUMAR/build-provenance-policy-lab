import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
AS_OF = "2026-06-05T12:10:00Z"


class CliTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, text=True,
                              capture_output=True, timeout=10)

    def fixture(self, name):
        return json.loads((ROOT / name).read_text(encoding="utf-8"))

    def temp_file(self, payload):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "input.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def output(self, *args, exit_code=0):
        result = self.invoke(*args)
        self.assertEqual(exit_code, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def seal(self, steps, key_policy="policy.json"):
        return self.output("provenance.py", "seal", key_policy, steps, "--artifact", "artifact.txt")

    def verify(self, bundle, key_policy="policy.json", exit_code=0):
        return self.output("provenance.py", "verify", key_policy, bundle, "--artifact", "artifact.txt",
                           "--as-of", AS_OF, exit_code=exit_code)

    def test_fixture_seal_reproducible_and_verified(self):
        self.assertEqual(self.seal("plan.json"), self.fixture("bundle.json"))
        self.assertEqual(self.verify("bundle.json")["decision"], "allow")

    def test_tampered_key_owner_claim_is_denied(self):
        bundle = self.fixture("bundle.json")
        bundle["attestations"][-1]["statement"]["producer"] = "builder"
        result = self.verify(self.temp_file(bundle), exit_code=1)
        codes = {x["code"] for x in result["findings"]}
        self.assertTrue({"signature-mismatch", "signer-key-owner-mismatch"} <= codes)

    def test_missing_attestation_is_invalid(self):
        bundle = self.fixture("bundle.json")
        bundle["attestations"].pop()
        result = self.invoke("provenance.py", "verify", "policy.json", self.temp_file(bundle),
                             "--artifact", "artifact.txt", "--as-of", AS_OF)
        self.assertEqual(result.returncode, 2)
        self.assertIn("three ordered attestations", result.stderr)

    def test_new_key_not_valid_before_rotation(self):
        plan = self.fixture("plan.json")
        plan[0]["issued_at"] = "2026-06-05T12:01:00Z"
        result = self.verify(self.temp_file(self.seal(self.temp_file(plan))), exit_code=1)
        self.assertIn({"stage": "build", "code": "key-outside-issuance-window"}, result["findings"])

    def test_distinct_producers_must_not_share_hmac_key(self):
        policy = self.fixture("policy.json")
        policy["keys"]["reviewer-key"]["demo_key"] = policy["keys"]["builder-new"]["demo_key"]
        result = self.invoke("provenance.py", "verify", self.temp_file(policy), "bundle.json",
                             "--artifact", "artifact.txt", "--as-of", AS_OF)
        self.assertEqual(result.returncode, 2)
        self.assertIn("reuse key material", result.stderr)

    def test_post_dated_stage_fails(self):
        plan = self.fixture("plan.json")
        plan[-1]["issued_at"] = "2026-06-05T12:11:00Z"
        result = self.verify(self.temp_file(self.seal(self.temp_file(plan))), exit_code=1)
        self.assertIn({"stage": "approval", "code": "future-attestation"}, result["findings"])

    def test_cli_matrix(self):
        result = self.output("demo.py")
        self.assertEqual({k for k, v in result.items() if v["decision"] == "allow"}, {
            "valid-new-key", "valid-previous-key-after-retirement"
        })
        codes = {name: {x["code"] for x in report["findings"]} for name, report in result.items()}
        for case, reason in (("revoked-previous-key", "key-revoked"),
                             ("approval-denied", "approval-denied"),
                             ("valid-hmac-wrong-producer", "wrong-producer-for-stage"),
                             ("changed-artifact-digest", "artifact-digest-mismatch"),
                             ("stale-evidence", "stale-attestation"),
                             ("edited-envelope", "chain-link-mismatch")):
            self.assertIn(reason, codes[case])

    def test_exact_rotation_boundary_is_exclusive(self):
        plan = self.fixture("plan.json")
        plan[0].update(key_id="builder-old", issued_at="2026-06-05T12:08:00Z")
        result = self.verify(self.temp_file(self.seal(self.temp_file(plan))), exit_code=1)
        self.assertIn({"stage": "build", "code": "key-outside-issuance-window"}, result["findings"])


if __name__ == "__main__":
    unittest.main()
