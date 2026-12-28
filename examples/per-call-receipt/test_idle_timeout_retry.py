"""Idle-timeout retry checks for the per-call receipt example.

    python3 -I -S examples/per-call-receipt/test_idle_timeout_retry.py

Prints PASS or FAIL per check, then the count and RESULT=PASS or RESULT=FAIL.
The baseline path retries after a timeout and applies the effect twice.
The gated path reuses the caller-chosen operation id and applies it once.
"""
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from call_receipt import ReceiptLog, ReceiptLogError, check_receipt
from operation_gate import (
    OPERATION_ALREADY_RELEASED,
    OPERATION_ID_REQUIRED,
    OPERATION_ID_REUSED_WITH_DIFFERENT_ARGS,
    OPERATION_STORE_INVALID,
    Approval,
    BoundGate,
    OperationStore,
    UsedStore,
    argument_hash,
    summary_hash,
    tool_hash,
)


TOOL = {
    "name": "payments.transfer",
    "description": "Send one payment",
    "input_schema": {"amount": "string", "recipient": "string"},
    "version": "1",
}
ARGS = {"amount": "125.00", "recipient": "acct:demo-b"}
OTHER_ARGS = {"amount": "250.00", "recipient": "acct:demo-b"}
SUMMARY = "Approve one call.\nTool: payments.transfer\nAmount: 125.00"


class Target:
    def __init__(self):
        self.effects = 0
        self.seen = []

    def apply(self, arguments):
        self.effects += 1
        self.seen.append(dict(arguments))
        return {"ok": True, "n": self.effects}


def _approval(n):
    return Approval("appr-%d" % n, tool_hash(TOOL), summary_hash(SUMMARY))


def _gate(directory):
    log = ReceiptLog(os.path.join(directory, "receipts.log"))
    store = OperationStore(os.path.join(directory, "operations.log"))
    used = UsedStore(os.path.join(directory, "used.log"))
    return BoundGate(log, store, used), log, store, used


def blocked_reason(fn):
    try:
        fn()
    except Exception as exc:
        return str(exc)
    return None


def t01_baseline_double_effect(d):
    target = Target()
    first = _approval(1)
    target.apply(ARGS)
    first.spent = True
    # Idle timeout. The caller never saw the result and retries with a new approval.
    second = _approval(2)
    target.apply(ARGS)
    second.spent = True
    return target.effects == 2 and first.spent and second.spent


def t02_gated_single_effect(d):
    gate, log, store, used = _gate(d)
    target = Target()
    first = _approval(1)
    gate.execute(first, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    second = _approval(2)
    reason = blocked_reason(lambda: gate.execute(
        second, ARGS, target.apply, operation_id="op-pay-1",
        tool=TOOL, summary=SUMMARY))
    return (target.effects == 1 and reason == OPERATION_ALREADY_RELEASED
            and first.spent and not second.spent)


def t03_released_binds_fields(d):
    gate, log, store, used = _gate(d)
    target = Target()
    approval = _approval(1)
    head_before = used.head_hash()
    gate.execute(approval, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    released = [e for e in log.entries() if e["kind"] == "released"][0]
    return (
        released["approval_id"] == approval.id
        and released["tool_hash"] == tool_hash(TOOL)
        and released["summary_hash"] == summary_hash(SUMMARY)
        and released["argument_hash"] == argument_hash(ARGS)
        and released["operation_id"] == "op-pay-1"
        and released["used_store_head"] == head_before
    )


def t04_outcome_after_effect(d):
    gate, log, store, used = _gate(d)
    target = Target()
    gate.execute(_approval(1), ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    kinds = [e["kind"] for e in log.entries()]
    return kinds == ["released", "outcome"] and target.effects == 1


def t05_check_receipt_match(d):
    gate, log, store, used = _gate(d)
    target = Target()
    approval = _approval(1)
    head_before = used.head_hash()
    gate.execute(approval, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    ok, reason = check_receipt(
        log, approval.id, tool_hash(TOOL), summary_hash(SUMMARY),
        argument_hash(ARGS), "op-pay-1", head_before)
    return ok is True and reason == "OK" and log.verify()[0]


def t06_check_receipt_mismatch(d):
    gate, log, store, used = _gate(d)
    target = Target()
    approval = _approval(1)
    head_before = used.head_hash()
    gate.execute(approval, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    ok, reason = check_receipt(
        log, approval.id, tool_hash(TOOL), summary_hash(SUMMARY),
        argument_hash(OTHER_ARGS), "op-pay-1", head_before)
    return ok is False and type(reason) is str and reason != ""


def t07_check_receipt_broken_chain(d):
    gate, log, store, used = _gate(d)
    target = Target()
    approval = _approval(1)
    head_before = used.head_hash()
    gate.execute(approval, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    with open(log.path) as handle:
        text = handle.read()
    with open(log.path, "w") as handle:
        handle.write(text.replace("op-pay-1", "op-pay-X", 1))
    ok, reason = check_receipt(
        log, approval.id, tool_hash(TOOL), summary_hash(SUMMARY),
        argument_hash(ARGS), "op-pay-1", head_before)
    return ok is False and type(reason) is str and reason != ""


def t08_append_broken_chain_raises(d):
    gate, log, store, used = _gate(d)
    target = Target()
    gate.execute(_approval(1), ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    with open(log.path) as handle:
        lines = handle.read().splitlines(True)
    with open(log.path, "w") as handle:
        handle.write("".join(lines[:-1]))
        handle.write(lines[-1].replace('"ok"', '"no"', 1))
    raised = False
    try:
        log.append_outcome("op-pay-1", "ok")
    except ReceiptLogError:
        raised = True
    return raised


def t09_operation_id_required(d):
    gate, log, store, used = _gate(d)
    target = Target()
    approval = _approval(1)
    reason = blocked_reason(lambda: gate.execute(
        approval, ARGS, target.apply, operation_id=None,
        tool=TOOL, summary=SUMMARY))
    empty = blocked_reason(lambda: gate.execute(
        approval, ARGS, target.apply, operation_id="",
        tool=TOOL, summary=SUMMARY))
    return (reason == OPERATION_ID_REQUIRED and empty == OPERATION_ID_REQUIRED
            and not approval.spent and target.effects == 0)


def t10_already_released(d):
    gate, log, store, used = _gate(d)
    target = Target()
    first = _approval(1)
    gate.execute(first, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    second = _approval(2)
    reason = blocked_reason(lambda: gate.execute(
        second, ARGS, target.apply, operation_id="op-pay-1",
        tool=TOOL, summary=SUMMARY))
    return (reason == OPERATION_ALREADY_RELEASED and not second.spent
            and target.effects == 1)


def t11_reused_id_different_args(d):
    gate, log, store, used = _gate(d)
    target = Target()
    first = _approval(1)
    gate.execute(first, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    second = _approval(2)
    reason = blocked_reason(lambda: gate.execute(
        second, OTHER_ARGS, target.apply, operation_id="op-pay-1",
        tool=TOOL, summary=SUMMARY))
    return (reason == OPERATION_ID_REUSED_WITH_DIFFERENT_ARGS
            and not second.spent and target.effects == 1)


def t12_store_invalid_does_not_spend(d):
    gate, log, store, used = _gate(d)
    target = Target()
    first = _approval(1)
    gate.execute(first, ARGS, target.apply, operation_id="op-pay-1",
                 tool=TOOL, summary=SUMMARY)
    with open(store.path) as handle:
        text = handle.read()
    with open(store.path, "w") as handle:
        handle.write(text.replace("op-pay-1", "op-pay-Z", 1))
    second = _approval(2)
    reason = blocked_reason(lambda: gate.execute(
        second, ARGS, target.apply, operation_id="op-pay-2",
        tool=TOOL, summary=SUMMARY))
    return (reason == OPERATION_STORE_INVALID and not second.spent
            and target.effects == 1)


CHECKS = [
    ("01 baseline idle timeout retry applies the effect twice", t01_baseline_double_effect),
    ("02 gated idle timeout retry applies the effect once", t02_gated_single_effect),
    ("03 released line binds the six receipt fields", t03_released_binds_fields),
    ("04 outcome line is appended after the effect", t04_outcome_after_effect),
    ("05 check_receipt accepts a matching receipt", t05_check_receipt_match),
    ("06 check_receipt returns false on a field mismatch", t06_check_receipt_mismatch),
    ("07 check_receipt returns false on a broken chain", t07_check_receipt_broken_chain),
    ("08 append to a broken chain raises ReceiptLogError", t08_append_broken_chain_raises),
    ("09 missing operation id is OPERATION_ID_REQUIRED", t09_operation_id_required),
    ("10 reused operation id with same args is OPERATION_ALREADY_RELEASED", t10_already_released),
    ("11 reused operation id with different args is denied", t11_reused_id_different_args),
    ("12 invalid operation store does not spend the new approval", t12_store_invalid_does_not_spend),
]


def main():
    passed = 0
    failed = 0
    for name, fn in CHECKS:
        with tempfile.TemporaryDirectory() as directory:
            try:
                ok = bool(fn(directory))
            except Exception as exc:
                ok = False
                name = name + " (error %s)" % type(exc).__name__
        if ok:
            passed += 1
            print("PASS " + name)
        else:
            failed += 1
            print("FAIL " + name)
    total = passed + failed
    print("%d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if failed == 0 and total == 12 else "FAIL"))
    return 0 if failed == 0 and total == 12 else 1


if __name__ == "__main__":
    sys.exit(main())
