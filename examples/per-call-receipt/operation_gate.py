"""Operation-bound gate for retries after an idle timeout.

BoundGate.execute records a caller-chosen operation_id. A retry reuses
that id. A denial raises Blocked and does not spend the new approval.
"""
import hashlib
import json
import os

from call_receipt import (
    GENESIS, ReceiptLog, ReceiptLogError, digest_value,
)


OPERATION_ALREADY_RELEASED = "OPERATION_ALREADY_RELEASED"
OPERATION_ID_REQUIRED = "OPERATION_ID_REQUIRED"
OPERATION_ID_REUSED_WITH_DIFFERENT_ARGS = "OPERATION_ID_REUSED_WITH_DIFFERENT_ARGS"
OPERATION_STORE_INVALID = "OPERATION_STORE_INVALID"
APPROVAL_ALREADY_USED = "APPROVAL_ALREADY_USED"
RECEIPT_LOG_INVALID = "RECEIPT_LOG_INVALID"


class Blocked(Exception):
    pass


def argument_hash(arguments):
    return digest_value(arguments)


def tool_hash(tool):
    return digest_value(tool)


def summary_hash(summary):
    if type(summary) is not str:
        summary = json.dumps(summary, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(summary.encode("utf-8")).hexdigest()


class Approval:
    def __init__(self, approval_id, tool_hash_value, summary_hash_value):
        self.id = approval_id
        self.tool_hash = tool_hash_value
        self.summary_hash = summary_hash_value
        self.spent = False


class UsedStore:
    """Minimal used-approval store. Records an approval id before the effect."""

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
            return False
        for i, entry in enumerate(entries):
            digest = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            expect = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if entry.get("seq") != i or entry.get("prev") != prev or digest != expect:
                return False
            prev = digest
        return True

    def head_hash(self):
        if not self.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        entries = self._entries()
        if not entries:
            return GENESIS
        return entries[-1]["hash"]

    def consume(self, approval_id):
        if not self.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        entries = self._entries()
        used = {entry.get("approval_id") for entry in entries}
        if approval_id in used:
            raise Blocked(APPROVAL_ALREADY_USED)
        prev = entries[-1]["hash"] if entries else GENESIS
        body = {"seq": len(entries), "approval_id": approval_id, "prev": prev}
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode("utf-8")
        ).hexdigest()
        with open(self._path, "a") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        return body["hash"]


class OperationStore:
    """Hash-chained record of released operation ids and argument hashes."""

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
            return False
        for i, entry in enumerate(entries):
            digest = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            expect = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if (entry.get("seq") != i or entry.get("prev") != prev
                    or digest != expect
                    or type(entry.get("operation_id")) is not str
                    or type(entry.get("argument_hash")) is not str):
                return False
            prev = digest
        return True

    def lookup(self, operation_id):
        if not self.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        found = None
        for entry in self._entries():
            if entry.get("operation_id") == operation_id:
                found = entry
        return found

    def record(self, operation_id, argument_hash_value, approval_id):
        if not self.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        entries = self._entries()
        prev = entries[-1]["hash"] if entries else GENESIS
        body = {
            "seq": len(entries),
            "operation_id": operation_id,
            "argument_hash": argument_hash_value,
            "approval_id": approval_id,
            "prev": prev,
        }
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode("utf-8")
        ).hexdigest()
        with open(self._path, "a") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        return body


class BoundGate:
    def __init__(self, receipt_log, operation_store, used_store=None):
        self.receipt_log = receipt_log
        self.operation_store = operation_store
        self.used_store = used_store

    def execute(self, approval, arguments, effect, operation_id=None,
                tool=None, summary=None):
        if type(operation_id) is not str or operation_id.strip() == "":
            raise Blocked(OPERATION_ID_REQUIRED)
        if not self.operation_store.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        if self.used_store is not None and not self.used_store.verify():
            raise Blocked(OPERATION_STORE_INVALID)
        try:
            intact, _reason = self.receipt_log.verify()
        except (OSError, ValueError):
            intact = False
        if not intact:
            raise Blocked(RECEIPT_LOG_INVALID)

        args_digest = argument_hash(arguments)
        prior = self.operation_store.lookup(operation_id)
        if prior is not None:
            if prior.get("argument_hash") != args_digest:
                raise Blocked(OPERATION_ID_REUSED_WITH_DIFFERENT_ARGS)
            raise Blocked(OPERATION_ALREADY_RELEASED)

        if approval.spent:
            raise Blocked(APPROVAL_ALREADY_USED)

        live_tool_hash = approval.tool_hash if tool is None else tool_hash(tool)
        live_summary_hash = (approval.summary_hash if summary is None
                             else summary_hash(summary))
        used_head = GENESIS if self.used_store is None else self.used_store.head_hash()

        try:
            self.receipt_log.append_released(
                approval.id, live_tool_hash, live_summary_hash,
                args_digest, operation_id, used_head,
            )
        except ReceiptLogError:
            raise Blocked(RECEIPT_LOG_INVALID)

        self.operation_store.record(operation_id, args_digest, approval.id)
        if self.used_store is not None:
            self.used_store.consume(approval.id)
        approval.spent = True

        try:
            result = effect(arguments)
        except Exception as exc:
            try:
                self.receipt_log.append_outcome(
                    operation_id, "error", type(exc).__name__)
            except ReceiptLogError:
                raise Blocked(RECEIPT_LOG_INVALID)
            raise
        try:
            self.receipt_log.append_outcome(operation_id, "ok")
        except ReceiptLogError:
            raise Blocked(RECEIPT_LOG_INVALID)
        return result
