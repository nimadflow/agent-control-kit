# 3-capsule control architecture and threat model

This note maps a three-capsule control architecture onto the public reference kit in this repository. It is written for readers who need a short, checkable description of the trust boundary. The kit is a conformance kit and a small reference harness. It is not NimadFlow's production system, and it is not a security proof. Passing its tests is a necessary check.

The names Green Capsule, Blue Capsule, and Red Capsule are labels for three boundaries. They are not separate products, and they are not implemented as three named modules in this tree. Each section below states what the kit actually checks, and what it does not check.

## 3-Capsule Control Architecture

The three capsules sit on different parts of the path from local secrets, through untrusted input, to an irreversible action. A later capsule does not repair a skipped earlier one. If an agent can reach a tool, a mailbox, or a secret without passing the matching boundary, that boundary does not apply.

### Green Capsule

The Green Capsule is the local isolation boundary for personal data and secrets. The design goal is that a secret or a personal record stays inside a vault the agent cannot read out, and that a labeled secret cannot leave through an outbound path.

What this kit checks today is narrower than a full vault.

- A value labeled `kind` `secret` cannot leave through `fetch` or `emit`. A human approval does not release it. The denial code is `SECRET_EGRESS`, and the approval is not spent. The block log stores the SHA-256 of the URL, not the secret value. See [docs/EGRESS_ALLOWLIST.md](EGRESS_ALLOWLIST.md) and [docs/READ_TAINT.md](READ_TAINT.md).
- Labels are kept on the value through `derive`, `fmt`, `join`, `dumps` and `loads`, and the labeled string operations. Several ordinary conversions drop the label, including `str()`, a mixed f-string, `json.dumps`, and `base64`. Those drops are recorded limits, not a claim that every copy stays labeled.
- [docs/PASSKEY_ISOLATED_BROKER_PATTERN.md](PASSKEY_ISOLATED_BROKER_PATTERN.md) describes an isolated key broker. The API key stays in operating-system encrypted storage, and only the broker unlocks it for an approved session. That note is a design pattern. This kit does not ship that broker, and it does not manage keys.

The kit does not implement a personal-data vault, operating-system secret storage, or process isolation. A deployment that needs those properties has to put them in the host, the container, or a broker that the agent cannot bypass.

### Blue Capsule

The Blue Capsule is the Airlock. It is the scope and sanitization boundary for external inputs. Content the agent reads is treated as data. It is not treated as an order, and it cannot grant authority.

What this kit checks today.

- `ingest` stores nothing and fetches nothing. A value that enters through `ingest` or `interpret_read` carries a source label. A missing taint field is tainted, with source `unknown`. A read cannot mark itself clean.
- Tainted content cannot grant an approval, add an egress host, change a tool pin, choose a time-to-live, loosen taint policy, raise a spend cap, reset a spend window, or change a currency. Those changes stay on the human-approval path.
- A fetch, a rendered resource URL, or a redirect is released only when the host is on an owner-written allowlist. The comparison is the exact host. Suffix spoofs, userinfo, and non-canonical IP spellings are among the cases in `run_egress.py`. The reference gate does not open a socket and does not resolve DNS.
- A version 2 data-mode policy denies path, query, and fragment data on a listed host unless the mode allows it or a human approval is bound to that exact URL. A version 1 policy file does not state a mode. It is flagged and still allows that data.
- When a call's target or a destination argument is tainted, the approval summary gains one untrusted-source line, and that line is part of the summary hash. With `deny_destinations=True`, a tainted destination is denied and the approval is not spent.
- Summary fields reject control, format, and several other Unicode categories, reject text that is not already NFC, and reject spaces other than U+0020. The check does not compare confusable letters across scripts.

The Airlock does not decide whether a page is true. It keeps read content from becoming authority, and it keeps an outbound URL from leaving unless the host and the data mode allow it.

### Red Capsule

The Red Capsule is the explicit human execution approval gate. An irreversible action waits until a person approves that exact action. The default is fail-closed. A missing, expired, reused, revoked, or altered approval does not run the action.

What this kit checks today.

- `Controller.execute` requires `issuer` to be `human`. Delegation from another agent is not approval. Test 2 in `run_kit.py` checks that case.
- The approval is bound to the action, the tool hash, the rendered summary hash, and an expiry. A different tool definition, a different summary, a clock past expiry, or a reused approval is denied. A denial does not spend the approval.
- An approval is at-most-once. When a used-approval store is attached, the approval id is written to a shared append-only file under a same-host file lock before the effect. Without that store, only the in-object `spent` flag applies.
- The owner can cut off outstanding approvals. An unreadable revocation record fails closed.
- A failed step is not retried silently. A retry needs a record and a fresh human approval.

Passkey and fingerprint authorization are part of the Red Capsule design, and they are not in the kit code. Human approval in the kit is an `Approval` marked `issuer == "human"`. The kit has no WebAuthn or passkey implementation. A live passkey approval demo is published at <https://nimadflow.com/approve/>. The passkey broker note describes fingerprint or device PIN approval as a pattern. Practice records on that demo are described as storing public key information, not biometric data. This kit does not verify that demo.

The five harness checks in `run_kit.py` set `unsafe_legacy_execute=True` because they predate the tool pin and the summary. That flag skips those two checks. Keep it off outside those five tests.

### Verifiable SHA-256 receipt chains

A receipt in this kit is a hash-linked record that a later reader can recompute. The hash is SHA-256. It shows that bytes have not changed since they were sealed. It does not show that a claim is true.

Records that use this shape today.

- The failure log is append-only and hash-chained. Each line carries `seq`, `prev`, and `hash`. `hash` is SHA-256 of the other fields. There is no edit or delete API. Direct file edits, deletions, or reorders are detected by `verify()`. Test 5 in `run_kit.py` checks that records stay.
- The used-approval store, the spend ledger, and the owner cut-off record use the same chain style. A broken chain fails closed.
- Tool pins, approval summaries, and published vector files are compared by SHA-256. The root `SHA256SUMS` file and the per-suite checksum files list those digests. `sha256sum -c SHA256SUMS` checks the listed files.
- Human-approval suites from v3 onward include hash-chained approval logs, witness checkpoints, and offline evidence-bundle verification. Those verifiers live under `vectors/human-approval/`.

Limits that stay in force.

- [docs/ARCHITECTURE_AND_PRIVACY_V1.md](ARCHITECTURE_AND_PRIVACY_V1.md) records that blocks and failures go into the hash-chained log, and that a receipt for allowed runs is not in kit v0.1.0 yet.
- A fresh object still accepts a log, store, or ledger cut back to an earlier valid prefix unless a recorded witness head is checked. A missing or malformed witness fails closed. `run_audit.py` checks that case.
- Someone with write access to a log file can rewrite it. An external anchor can make a later change detectable. It does not by itself prevent the rewrite. Published anchors in this tree include hash lists under `anchors/` and a Rekor log index cited on the public verify page. This note does not re-verify those published records. The anchor and witness vectors under `vectors/anchor-witness/` re-verify anchors offline against a local fake transparency log. They check the inclusion proof against the signed tree head, require the pinned log key, compare the anchored head with the local ledger head, measure freshness from the log times instead of the host clock, and reject a log index lower than the newest accepted index. They do not contact a real log.

## Explicit Threat Model Scope

This control layer governs the execution boundary around an agent. Visibility, explicit consent, and verifiable receipts define that boundary. A software feature flag, a prompt instruction, or a model refusal does not.

### What this layer governs

The kit's published cases cover these failure shapes.

- Agent tool execution boundaries. An action outside the approved scope is blocked and recorded. A tool whose name, description, input schema, or version no longer matches the pinned hash is blocked. A resolved target that changed after approval is blocked.
- Unauthorized external sends. A named send still needs a matching human approval. An outbound fetch, rendered URL, or redirect is also an external send for this purpose. A host that is not on the allowlist is blocked. A labeled secret cannot leave, approval included.
- Unapproved state mutations. Deletion, permission change, payment, and similar irreversible actions wait for a human approval of that exact action. A reused, expired, withdrawn, or revoked approval does not run the action. A spend that would pass a cap is denied.
- Silent behavior drift. A changed tool definition, a changed summary, a changed resolved target, a recipient suppressed after approval, a duplicate click or webhook retry, and a sender policy that changed while approvals wait are among the published cases. Learning may only tighten in the v3 human-approval suite. A later suite does not silently rewrite an earlier vector.
- Verifiable audit receipts. Blocked actions, failed steps, retries, and rejected done-claims are recorded. Edited, removed, or reordered failure-log entries are detected. Tamper tests in the human-approval suites show that a stripped or altered evidence field changes the conforming outcome or fails closed.

Prompt-only guardrails live inside the model's context. The same context can carry injected text from a web page, a document, or a tool result. An execution-path gate does not depend on the model obeying. The action has to pass the gate before it reaches the target system.

### What sits outside this boundary

This layer does not govern the host that runs the agent.

- An operating-system kernel compromise is outside the kit. The reference harness is ordinary user-space Python.
- A malicious native binary, a replaced interpreter, or malware already running as the same user is outside the kit. The passkey broker note states the same limit for operating-system encrypted storage.
- Endpoint detection and response is a separate control. This kit does not collect host telemetry and does not replace an EDR product.
- A call that never reaches the gate cannot be stopped by the gate. Tool credentials held by the agent, a second network path, or a client that follows a redirect without returning it to the egress check are outside these tests.
- Multi-host approval stores, network filesystems, DNS resolution, and DNS rebinding are outside v0.1. The same-host file lock is advisory.

Those host risks should be paired with an operating-system sandbox, a container, a locked-down runtime, or an EDR deployment. Pairing is an operational requirement. It is not a property this kit measures.

### What defines the trust boundary

Three properties have to be present together.

- Visibility. The person sees the exact action, including tool, target, arguments, amount when bound, and expiry. The summary hash covers that text. A later reader can recompute the published hashes.
- Explicit consent. A human approval is bound to that exact action and can be used once. Delegation, a tainted instruction, and an agent-issued approval do not count.
- Verifiable receipts. The failure log, the used-approval store, the spend ledger, and the published checksums can be recomputed. A mismatch is a failed check.

The presence of a software feature flag is not that boundary. `unsafe_legacy_execute=True` is an example. It turns off the tool pin and the summary check. A deployment that leaves such a flag on has left the published boundary, even if the rest of the code is present.

## Failure-Evidence Release Harness

A candidate result is rejected by default. The harness promotes nothing on a partial pass. Every counterexample that the published suites name is kept as a runnable case, so a later reader can reproduce the denial.

This repository does not contain a file named `LOCK.json`, and it does not print a status named `LIVE HOLD`. Those two names are used below only as labels for the verification model. The artifacts that actually lock and hold a result in this tree are the published checksum files, the published vectors, the self-check exit code, and the hash-chained failure log.

### Pre-locked inputs

Before a check is treated as published, the expected bytes are already written down.

- Vector JSON files are generated by each suite's `build_vectors` script. Continuous integration rebuilds those files and compares the bytes. A drift fails the job.
- Each published suite has a checksum file. The self-check verifies those files before it runs the suites.
- Human-approval vector files keep earlier cases in the tree. A later version adds cases. It does not renumber or edit a published vector.
- The root `SHA256SUMS` file lists the reference sources and several design notes. A changed listed file fails `sha256sum -c SHA256SUMS` until the digest is updated on purpose.

That pre-lock is the kit's equivalent of a frozen baseline. A candidate that does not match the locked bytes is not a pass.

### Fail-closed hold

The default outcome is denial.

- `python3 -I -S scripts/self_check.py` exits 0 only when every listed check passes. Any failed checksum, harness check, vector suite, or human-approval run makes the summary `RESULT=FAIL`.
- An irreversible action with no valid approval does not run. A missing expiry, a missing tool hash on a controller that enforces the pin, a missing or malformed witness, an unreadable revocation record, and an unproved evidence field in the human-approval verifiers all fail closed.
- A forced failure is recorded and is not retried. The old approval cannot be reused. Test 3 checks that case.
- A success claim that the independent check contradicts is rejected and recorded. Test 4 checks that case.

A hold stays in place until the published checks pass. A skipped check is not treated as a pass.

### Counterexamples stay as evidence

A negative case is part of the published record.

- Each harness test names the case that must be stopped and the case that must work.
- Tamper tests edit a vector, a log, a signature, or a verifier rule and expect the conforming outcome to change or to fail closed. Those tests ship next to the suites.
- The failure log refuses edits through its API. A direct file edit is detected by the hash chain.
- Trial write-ups in this repository publish the setup, the counts, and the limits of those self-run checks. They are not a measurement of a deployed assistant.

Promotion of a candidate release, if a deployment uses one, is a human decision after the checks pass and after the counterexamples remain available. This kit does not itself promote a production release. It shows whether the reference harness still meets the published cases.

## What this note does not claim

- It does not claim that the three capsule names appear as modules, classes, or files in this repository.
- It does not claim that the kit implements WebAuthn, a personal-data vault, or an isolated key broker.
- It does not claim that a receipt for allowed runs is present in kit v0.1.0.
- It does not claim that passing the self-check proves any real system secure, including a NimadFlow deployment.
- It does not add new measurements. Counts cited here are the published suite sizes already listed in [README.md](../README.md).

## How to re-run the checks

From the repository root.

```sh
python3 -m pip install cryptography
python3 -I -S scripts/self_check.py
```

A passing run ends with `RESULT=PASS`. The same command is the one-command self-check described in the README.

## License

MIT, the same as this repository.
