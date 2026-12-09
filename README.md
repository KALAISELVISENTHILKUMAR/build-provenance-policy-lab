# Build Provenance Policy Lab

An artifact hash proves only which bytes you have. This local lab asks a separate question: did the expected build, test, and approval producers each attest to those bytes, in order, under keys allowed by the current trust policy?

```text
artifact bytes → SHA-256 digest
                   ↓
build envelope → test envelope → approval envelope
                   ↓
trusted key registry + fixed verification time → allow/deny with evidence
```

The three envelopes bind the artifact digest, stage, producer identity, key ID, issuance time, stage result, and preceding envelope hash. The verifier recomputes the HMAC and digest, checks independent expected identities, applies an issuance window and freshness limit, rejects revoked keys, and refuses missing, rejected, or out-of-order evidence. Separate producer IDs are a policy requirement. An expired key can validate a claim issued within its old interval; a key revoked at evaluation time is rejected entirely. Key validity end is exclusive and revocation is effective when its recorded time is reached.

## Reproduce locally

Python 3.10+, standard library only. Run from the repository root.

```sh
python3 provenance.py seal policy.json plan.json --artifact artifact.txt > build-bundle.json
python3 provenance.py verify policy.json build-bundle.json --artifact artifact.txt --as-of 2026-06-05T12:10:00Z
python3 demo.py
python3 -m unittest discover -v
```

The committed `bundle.json` matches the output of `seal`; it can also be used directly for verification. The verifier returns **0** (allowed), **1** (policy denied), or **2** (invalid input/evidence format). The demo deliberately exercises negative cases but exits **0** when it successfully prints the matrix.

## Interview demo

1. Verify the fixture; expand `trust_evidence` to show which identity and key each stage used.
2. Show two builds in the overlap: both the old and new key were valid at issuance. Retire the old key without invalidating its in-window record, then mark it revoked and show the denial.
3. Point to `valid-hmac-wrong-producer`: cryptographic validity does not imply that the producer was authorized to run that stage. Contrast it with edited evidence and an independently denied approval.

## Limits and extension

This is not a production signature or attestation service. HMAC is a symmetric message-authentication code, and all keys are public, visibly synthetic constants. Anyone can make acceptable-looking demo evidence. The lab does not prove who executed a build, provide public verification, validate external identities, prove human approval, prove issue time, stop replay of a still-fresh bundle, or retrieve revocation information. It assumes its local policy file and evaluation clock are trusted; historical issuance dates can be backdated by anyone who holds a key.

Production would require protected signing identities, externally verifiable format and signatures, trusted time and policy distribution, and verification at a separate trust boundary. The lab makes no CI, deployment, cloud, or spend claims. AI-assisted portfolio project with offline synthetic fixtures.
