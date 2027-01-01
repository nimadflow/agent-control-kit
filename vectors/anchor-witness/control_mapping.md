# Anchor and witness control mapping

This table maps the 16 vectors in [`anchor_witness_vectors.json`](anchor_witness_vectors.json), profile `anchor-witness/1`, to NIST SP 800-53 Rev 5 controls. The descriptions, expected verdicts, reason codes and canonical control tags are taken from the vector file. See the [suite README](README.md) for the full description of the check.

| Vector ID | Case description | Expected verdict | Reason code | Canonical control tags | Overlay view |
|---|---|---|---|---|---|
| AW-01 | A fresh anchor from the pinned log, included under its signed tree head, matches the local ledger head. | accept | none | SI-7 |  |
| AW-02 | The anchor was integrated more than one window before the signed tree head. The host clock is set close to the integrated time, so a host-clock check would call it fresh. | reject | `ANCHOR_STALE` | SI-7 |  |
| AW-03 | The same older anchor is fresh when the signed tree head itself is from soon after it was integrated. | accept | none | SI-7 |  |
| AW-04 | The inclusion proof is valid, but the anchored ledger head is not the local ledger head. | reject | `WITNESS_HEAD_MISMATCH` | SI-7, AU-9(2) | SI-7 |
| AW-05 | The tree head is signed by a log key that is not the pinned key. | reject | `LOG_KEY_NOT_PINNED` | AU-9(2), AU-9(3) | AU-9(3), SI-7 |
| AW-06 | The witness is a copy on a second device under the same administrator. It is not a log entry and carries no inclusion proof. | reject | `WITNESS_NOT_INDEPENDENT` | AU-9(2), AU-9(3) | AU-9(2), SI-7 |
| AW-07 | Index 3 anchors HEAD_B, and the local ledger head is HEAD_B, so the witness head matches. | accept | none | SI-7, AU-9(2) |  |
| AW-08 | The anchor is stale by the log times. The host clock was moved back to before the integrated time, so a host-clock age is negative and looks fresh. | reject | `ANCHOR_STALE_HOST_CLOCK_ROLLBACK` | SI-7 |  |
| AW-09 | The host clock is behind the integrated time, but the anchor is fresh by the log times, so the anchor is accepted. | accept | none | SI-7 |  |
| AW-10 | An older anchor that is valid and fresh is presented after a newer anchor at index 4 was accepted. | reject | `ANCHOR_INDEX_REPLAY` | SI-7, AU-9(2) |  |
| AW-11 | The newest anchor at index 5 is presented after index 4 was accepted. | accept | none | SI-7, AU-9(2) |  |
| AW-12 | The same anchor at index 4 is checked again. An equal index is not a decrease. | accept | none | SI-7, AU-9(2) |  |
| AW-13 | The anchor at index 1 is replayed under its own earlier signed tree head after index 2 was accepted. It is fresh by those log times. | reject | `ANCHOR_INDEX_REPLAY` | SI-7, AU-9(2) |  |
| AW-14 | One byte of the inclusion proof is changed. | reject | `INCLUSION_PROOF_INVALID` | SI-7 | SI-7, AU-9(3) |
| AW-15 | The signed tree head timestamp is changed after signing. | reject | `STH_SIGNATURE_INVALID` | SI-7 | SI-7, AU-9(3) |
| AW-16 | The witness is missing. | reject | `ANCHOR_EVIDENCE_MALFORMED` | SI-7 |  |

## Notes

### Canonical tags

The per-case control tags in the vector file are canonical. The overlay view column records the different mapping in the overlay draft and is filled only where the overlay draft differs from those tags. An empty overlay view means there is no recorded difference.

### Same administrative control

Rejecting a witness under the same administrative control is overlay tailoring. It is not baseline SP 800-53 Rev 5 AU-9(2), which requires audit records to be stored on a physically different system or component. The vectors check the witness kind label only. They do not by themselves demonstrate physical or administrative separation.

### Scope

The suite exercises a local synthetic transparency log with test keys. It does not verify a real Rekor production log entry.

### Known boundary cases without vectors

Two known boundary cases have no vectors yet. A contributor has offered to add them.

- The age of the anchor is exactly equal to the freshness window. This case is accepted.
- The tree-head timestamp is earlier than the integrated time. This case is rejected as malformed with `ANCHOR_EVIDENCE_MALFORMED`.
