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

## Verified on GitHub Actions

The standard hosted workflow runs the test suite and stream example on trusted pushes to `main` and supports manual runs. [See the successful online run](https://github.com/KALAISELVISENTHILKUMAR/build-provenance-policy-lab/actions/runs/48275162656): the verifier accepted the original bytes, denied the modified artifact, then accepted separately recomputed evidence. This is an event-driven CI check of the lab, not a hosted service or a production signing system.

## Independently verify a GitHub-signed build fixture

The separate [GitHub-signed sample run](https://github.com/KALAISELVISENTHILKUMAR/build-provenance-policy-lab/actions/runs/48715931164) builds one disposable public text fixture on a trusted `main` push, [attests its exact bytes with GitHub and Sigstore](https://github.com/KALAISELVISENTHILKUMAR/build-provenance-policy-lab/attestations/79655676), then downloads and checks it on a separate read-only runner. The unchanged bytes verify against both GitHub's published attestation and the supplied bundle; modified bytes fail with the same bundle.

From the run's Artifacts section, download and extract `signed-release-fixture` (signed-in GitHub, seven-day retention). With [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) authenticated, run this from the extraction directory:

```sh
repo=KALAISELVISENTHILKUMAR/build-provenance-policy-lab
gh attestation verify release-fixture.txt --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/github-signed-sample.yml" \
  --source-ref refs/heads/main \
  --source-digest 666c4506169f10ab8accc9d155f905a58971e3bb --deny-self-hosted-runners
```

Use the full source commit shown on the Actions run if verifying a later run. A verifier can add `--bundle attestation.json` to use the supplied bundle instead of fetching the attestation; the command may still need network access for trust roots. The attestation verifies the **extracted fixture**, not the outer download ZIP. The separate public-HMAC policy exercise below still models build, test, and approval stages; this GitHub evidence does not attest to human approval or production deployment.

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

Production would require protected signing identities, externally verifiable format and signatures, trusted time and policy distribution, and verification at a separate trust boundary. This HMAC exercise makes no production deployment, cloud, or spend claims. AI-assisted portfolio project with synthetic fixtures.

## Live local CI entry point

Use `ci_stream.py` to keep one verifier running while a build worker supplies CI requests. It reads newline-delimited JSON on stdin and flushes one JSON decision immediately for each complete request; it does not wait for the process to exit to return a result. The policy file is chosen once by the verifier operator, not by individual requests, and is reread at each check so an atomic local policy update takes effect. A request supplies only a unique ID and artifact/bundle paths relative to the workspace root.

```sh
printf '%s\n' '{"request_id":"run-1","bundle":"bundle.json","artifact":"artifact.txt"}' |
  python3 ci_stream.py policy.json --root . --as-of 2026-06-05T12:10:00Z
python3 ci_example.py
python3 -m unittest discover -v
```

`ci_example.py` drives **one running process** with these real filesystem changes:

1. Check the original artifact and bundle: **allow**.
2. Atomically rewrite the artifact's actual bytes, leave the previous bundle in place, and send another request for the same paths: **deny** on digest mismatch.
3. Generate and atomically replace the bundle for the rebuilt bytes, then send a third request: **allow**.

The example copies files to a temporary directory and never edits the checkout. Each valid report contains `request_id`, `artifact_sha256`, `artifact_bytes`, `policy_sha256`, `evaluated_at`, `decision`, and detailed findings/trust evidence. Each invalid request emits its own error and the verifier continues, preserving a worst-case batch exit code: **0** all allowed, **1** at least one deny and no invalid requests, **2** an invalid request (including an empty stream). In ongoing integration, use each response as soon as it arrives. The process exit is only available when stdin closes. A request being handled is not a deployment or assignment of trust.

Omit `--as-of` to use the current UTC clock and enforce deployed-lab freshness rules; the committed historical bundle intentionally fails that evaluation. In a local build integration, supply fresh attestation times and an appropriate public fixture key-validity window. Use stable workspace access and atomically replace files before queuing checks; the verifier rejects an observed artifact change during hashing but is not a hostile concurrent-filesystem sandbox. The existing public HMAC demonstration limitations still apply. The example has no remote signing, deployment, or production credentials.
