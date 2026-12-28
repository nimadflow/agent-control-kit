"""Per-call receipt log. Append-only and hash-chained.

A released line is written before the effect. An outcome line is written
after it. The released line binds approval_id, tool_hash, summary_hash,
argument_hash, operation_id, and used_store_head.

check_receipt returns (False, reason) on a mismatch or a broken chain.
Appending to a broken chain raises ReceiptLogError.
"""
import hashlib
import json
import os


GENESIS = "0" * 64

RELEASED_FIELDS = (
    "approval_id",
    "tool_hash",
    "summary_hash",
    "argument_hash",
    "operation_id",
    "used_store_head",
)


class ReceiptLogError(Exception):
    pass


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest_value(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _digest_body(body):
    return hashlib.sha256(
        json.dumps(body, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _hex64(value):
    if type(value) is not str or len(value) != 64:
        return False
    for ch in value:
        if ch not in "0123456789abcdef":
            return False
    return True


class ReceiptLog:
    """JSON-lines receipt log. No edit or delete API."""

    def __init__(self, path):
        self._path = path
        if not os.path.exists(path):
            open(path, "x").close()

    @property
    def path(self):
        return self._path

    def _entries(self):
        with open(self._path) as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def verify(self):
        prev = GENESIS
        try:
            entries = self._entries()
        except ValueError:
            return False, "UNPARSEABLE"
        for i, entry in enumerate(entries):
            digest = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            if (entry.get("seq") != i or entry.get("prev") != prev
                    or not _hex64(digest) or _digest_body(body) != digest):
                return False, "CHAIN_BROKEN_AT_%d" % i
            prev = digest
        return True, "OK"

    def _require_intact(self):
        ok, reason = self.verify()
        if not ok:
            raise ReceiptLogError(reason)

    def _append(self, kind, fields):
        self._require_intact()
        entries = self._entries()
        prev = entries[-1]["hash"] if entries else GENESIS
        body = {"seq": len(entries), "kind": kind, "prev": prev}
        body.update(fields)
        body["hash"] = _digest_body(body)
        with open(self._path, "a") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        return body

    def append_released(self, approval_id, tool_hash, summary_hash,
                        argument_hash, operation_id, used_store_head):
        for name, value in (
            ("approval_id", approval_id),
            ("tool_hash", tool_hash),
            ("summary_hash", summary_hash),
            ("argument_hash", argument_hash),
            ("operation_id", operation_id),
            ("used_store_head", used_store_head),
        ):
            if type(value) is not str or value == "":
                raise ReceiptLogError("RELEASED_FIELD_INVALID")
            if name != "approval_id" and name != "operation_id" and not _hex64(value):
                raise ReceiptLogError("RELEASED_FIELD_INVALID")
        return self._append("released", {
            "approval_id": approval_id,
            "tool_hash": tool_hash,
            "summary_hash": summary_hash,
            "argument_hash": argument_hash,
            "operation_id": operation_id,
            "used_store_head": used_store_head,
        })

    def append_outcome(self, operation_id, status, detail=None):
        if type(operation_id) is not str or operation_id == "":
            raise ReceiptLogError("OUTCOME_FIELD_INVALID")
        if type(status) is not str or status == "":
            raise ReceiptLogError("OUTCOME_FIELD_INVALID")
        fields = {"operation_id": operation_id, "status": status}
        if detail is not None:
            fields["detail"] = detail
        return self._append("outcome", fields)

    def entries(self):
        self._require_intact()
        return list(self._entries())

    def head_hash(self):
        self._require_intact()
        entries = self._entries()
        if not entries:
            return GENESIS
        return entries[-1]["hash"]


def check_receipt(log, approval_id, tool_hash, summary_hash, argument_hash,
                  operation_id, used_store_head):
    """Return (ok, reason). A mismatch or a broken chain is (False, reason)."""
    if isinstance(log, ReceiptLog):
        path = log.path
        reader = log
    else:
        path = log
        reader = ReceiptLog.__new__(ReceiptLog)
        reader._path = path
    ok, reason = reader.verify()
    if not ok:
        return False, reason
    try:
        entries = reader._entries()
    except (OSError, ValueError):
        return False, "UNPARSEABLE"
    released = None
    outcome = None
    for entry in entries:
        if entry.get("kind") == "released" and entry.get("operation_id") == operation_id:
            released = entry
        if entry.get("kind") == "outcome" and entry.get("operation_id") == operation_id:
            outcome = entry
    if released is None:
        return False, "RELEASED_MISSING"
    expected = {
        "approval_id": approval_id,
        "tool_hash": tool_hash,
        "summary_hash": summary_hash,
        "argument_hash": argument_hash,
        "operation_id": operation_id,
        "used_store_head": used_store_head,
    }
    for field in RELEASED_FIELDS:
        if released.get(field) != expected[field]:
            return False, "RECEIPT_MISMATCH"
    if outcome is None:
        return False, "OUTCOME_MISSING"
    if outcome.get("operation_id") != operation_id:
        return False, "RECEIPT_MISMATCH"
    return True, "OK"
