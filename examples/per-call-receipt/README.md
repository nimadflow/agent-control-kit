# Per-call receipt and operation binding

This folder is a reference example for gn409. It is a runnable check, not a production gate.

A released line is written before the effect. An outcome line is written after it. The released line binds the approval id, the tool hash, the summary hash, the argument hash, the operation id, and the used-store head. `check_receipt` returns a false pair on a mismatch or a broken chain. Appending to a broken chain raises `ReceiptLogError`.

`BoundGate.execute` records a caller-chosen operation id. A retry reuses that id. A missing id, a reused id, a reused id with different arguments, or an invalid operation store is denied. The denial does not spend the new approval.

The idle-timeout case is the retry after a caller never saw the result. Without the operation id the baseline path applies the effect twice. With the gated path the second attempt is denied and the effect stays at one.

## Run

From the repository root.

```sh
python3 -I -S examples/per-call-receipt/test_idle_timeout_retry.py
```

A passing run prints 12 of 12 and `RESULT=PASS`.

## Limits

This example does not open a network socket. It does not replace the kit harness. A receipt shows what was recorded. It does not show that a payment settled.
