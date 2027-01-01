# Anchor and witness vectors, profile anchor-witness/1

These vectors test a fail-closed check on an anchor that a ledger head leaves in an external append-only log. They come from a public discussion about how a single operator can keep an independent copy of a log head, and about how a freshness window should be measured. The discussion maps the integrity check to NIST SP 800-53 SI-7 and the protection and independent-copy requirements to AU-9(2) and AU-9(3). That mapping is a working draft for review. Nothing here says that NIST or anyone else has reviewed or endorsed these vectors.

The log in these vectors is a local fake transparency log. It uses the RFC 6962 and RFC 9162 Merkle tree, with SHA-256 leaf and node prefixes, inclusion proofs, and an Ed25519 signed tree head. The keys are test keys derived from fixed labels. Nothing contacts a network, and nothing reads a real Rekor entry.

## What the conforming check requires

The check in `anchor_verify.py` accepts an anchor only when all of the following hold. Any missing or malformed input is rejected.

1. The witness is an entry in the transparency log. A copy on a second device under the same administrator is not an independent copy, and it is rejected with `WITNESS_NOT_INDEPENDENT`.
2. The signed tree head verifies under the pinned log public key. A tree head that names another key is rejected with `LOG_KEY_NOT_PINNED`, and a bad signature is rejected with `STH_SIGNATURE_INVALID`.
3. The inclusion proof places the entry under that signed tree head. Otherwise the result is `INCLUSION_PROOF_INVALID`.
4. The ledger head inside the entry equals the local ledger head. Otherwise the result is `WITNESS_HEAD_MISMATCH`.
5. The log index is not lower than the newest index already accepted. Otherwise the result is `ANCHOR_INDEX_REPLAY`. An equal index is allowed.
6. Freshness is the signed tree head timestamp minus the entry's integrated time in the log. The window in these vectors is 86400 seconds. The host clock is not used to decide freshness.

The host clock is read for one purpose only. When an anchor is stale by the log times and the host clock is earlier than the integrated time, the rejection is labeled `ANCHOR_STALE_HOST_CLOCK_ROLLBACK` instead of `ANCHOR_STALE`. Both are rejections. A host clock that is behind cannot turn a stale anchor into an accepted one, and a fresh anchor is accepted even when the host clock is behind.

## Cases

| ID | Group | Expected | Reason |
|---|---|---|---|
| AW-01 | positive | accept | none |
| AW-02 | stale anchor | reject | `ANCHOR_STALE` |
| AW-03 | positive | accept | none |
| AW-04 | witness mismatch | reject | `WITNESS_HEAD_MISMATCH` |
| AW-05 | witness mismatch | reject | `LOG_KEY_NOT_PINNED` |
| AW-06 | witness mismatch | reject | `WITNESS_NOT_INDEPENDENT` |
| AW-07 | positive | accept | none |
| AW-08 | host clock rollback | reject | `ANCHOR_STALE_HOST_CLOCK_ROLLBACK` |
| AW-09 | positive | accept | none |
| AW-10 | anchor replay | reject | `ANCHOR_INDEX_REPLAY` |
| AW-11 | positive | accept | none |
| AW-12 | positive | accept | none |
| AW-13 | anchor replay | reject | `ANCHOR_INDEX_REPLAY` |
| AW-14 | fail closed | reject | `INCLUSION_PROOF_INVALID` |
| AW-15 | fail closed | reject | `STH_SIGNATURE_INVALID` |
| AW-16 | fail closed | reject | `ANCHOR_EVIDENCE_MALFORMED` |

The positive controls have the same shape as the negative cases. AW-03 is the older anchor from AW-02 under a tree head from soon after it was integrated. AW-07 is the index 3 anchor from AW-04 with a local ledger whose head matches it. AW-09 has a host clock behind the integrated time while the anchor is fresh by the log times. AW-11 and AW-12 present a newer index and the same index after index 4 was accepted. A verifier that rejects everything fails these controls.

## Mapping to SI-7, AU-9(2), and AU-9(3)

- Stale anchor, AW-02. SI-7 covers the integrity check, which includes deciding that an anchor is too old to rely on. The age comes from the log times.
- Witness mismatch, AW-04, AW-05, and AW-06. SI-7 covers checking that the anchored head is the local head. AU-9(2) and AU-9(3) cover the independent copy, which a log entry meets only when the inclusion proof checks against the signed tree head and the log key is pinned. A second device under the same administrator does not meet it.
- Host clock rollback, AW-08. SI-7 covers the integrity check. Measuring freshness from the log times keeps a rolled-back host clock from making a stale anchor look fresh.
- Anchor replay, AW-10 and AW-13. SI-7 covers the check that the newest accepted log index never decreases. AU-9(2) covers keeping the audit record from being replaced by an older valid copy.

The [control mapping](control_mapping.md) lists the expected verdict, reason code and canonical control tags for every vector, alongside the cases where the overlay draft differs.

## Negative control

`naive_verify` in `anchor_verify.py` is a deliberately weak verifier. It trusts the key named in the evidence, accepts a witness from a second device under the same administrator, measures freshness with the host clock, and does not check that the log index moves forward. It still checks the tree head signature, the inclusion proof, and the ledger head.

The weak verifier accepts 6 of the 10 bad vectors, AW-02, AW-05, AW-06, AW-08, AW-10, and AW-13. It rejects AW-04, AW-14, AW-15, and AW-16, because those fail checks it still performs. It accepts all 6 positive controls. The runner fails if this result changes.

## What these vectors do not show

- They do not check a real transparency log, a real Rekor entry, or the hash lists under `anchors/`.
- They do not show that the signed tree head timestamp is honest. They trust the pinned log for its timestamps.
- They do not store the newest accepted index. The caller supplies it in `last_accepted_log_index`, and that value has to be kept where the host cannot roll it back.
- They do not check consistency proofs between tree heads, and they do not check that the log is append-only beyond the inclusion proof for one entry.
- The Ed25519 code is plain Python for test vectors. It is not constant time.
- The existing witness check in `run_audit.py` is unchanged. It still compares local recorded heads and does not read a transparency log.

## Run

From the repository root, Python 3.8 or newer, standard library only.

```sh
python3 -I -S vectors/anchor-witness/run_vectors.py
python3 -I -S vectors/anchor-witness/build_vectors.py
```

From this folder.

```sh
sha256sum -c SHA256SUMS.txt
```

A passing run prints `anchor-witness vectors: 16/16` and `RESULT=PASS`. `build_vectors.py` rewrites `anchor_witness_vectors.json`, and the new file should be byte-identical to the committed one.
