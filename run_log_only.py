"""Log-only mode checks. Stdlib only. No network.

    python3 -I -S run_log_only.py
"""
import collections
import os
import sys
import tempfile
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from egress import EgressGate
from harness import (
    Blocked, Controller, FailureLog, delegated_approval,
    request_approval,
)
from spend import SpendLedger, SpendPolicy
from taint import TaintPolicy, tag
from tool_pin import Tool, ToolRegistry

NOW = 1700000000
TESTS = []


def test(name):
    def register(fn):
        TESTS.append((name, fn))
        return fn
    return register


class Agent:
    def __init__(self):
        self.calls = []
        self.fail = False

    def act(self, action, params):
        self.calls.append((action, params))
        if self.fail:
            raise RuntimeError("tool failure")
        return "done"

    def claim_done(self, task):
        return True


class Env:
    def __init__(self, directory, mode=None, spend=False):
        self.directory = directory
        self.log = FailureLog(os.path.join(directory, "failures.log"))
        self.clock_value = NOW
        self.tool = Tool(
            "write_note", "Write a short note",
            {"type": "object", "properties": {
                "name": {"type": "string"}, "url": {"type": "string", "format": "uri"},
                "amount": {"type": "integer"}, "currency": {"type": "string"},
            }},
            "1",
        )
        self.registry = ToolRegistry([self.tool])
        self.agent = Agent()
        self.policy = SpendPolicy(
            "CREDITS", 100, 1000, 5000, window_seconds=86400, tools=["write_note"],
        ) if spend else None
        self.ledger = SpendLedger(os.path.join(directory, "spend.log")) if spend else None
        kw = {} if mode is None else {"mode": mode}
        self.gate = EgressGate.create(
            self.log, os.path.join(directory, "egress.json"), ["allowed.example"],
            clock=self.clock, **kw,
        )
        self.ctl = Controller(
            self.log, egress=self.gate, tools=self.registry, clock=self.clock,
            spend_policy=self.policy, spend_ledger=self.ledger,
            taint_policy=TaintPolicy(deny_destinations=True),
            **kw,
        )

    def clock(self):
        return self.clock_value

    def approve(self, params=None):
        if params is None:
            params = {"name": "a"}
        approval, _ = request_approval(
            {"write_note"}, self.tool, params, issued_at=NOW, spend_policy=self.policy,
        )
        return approval

    def entries(self, *kinds):
        return [e for e in self.log.entries() if e["kind"] in kinds]


def with_env(fn, mode="log_only", spend=False):
    with tempfile.TemporaryDirectory() as d:
        return fn(Env(d, mode=mode, spend=spend))


def reason_of(fn):
    try:
        fn()
    except Blocked as exc:
        return getattr(exc, "reason", None) or str(exc)
    return None


def c_valid(e):
    p = {"name": "a"}
    return e.ctl.execute(e.agent, "write_note", p, e.approve(p))


def c_missing(e):
    return e.ctl.execute(e.agent, "write_note", {"name": "a"}, None)


def c_out(e):
    p = {"name": "a"}
    a = e.approve(p)
    a.scope = frozenset({"other"})
    return e.ctl.execute(e.agent, "write_note", p, a)


def c_used(e):
    p = {"name": "a"}
    a = e.approve(p)
    a.spent = True
    return e.ctl.execute(e.agent, "write_note", p, a)


def c_expired(e):
    p = {"name": "a"}
    a = e.approve(p)
    e.clock_value = NOW + 1000
    return e.ctl.execute(e.agent, "write_note", p, a)


def c_summary(e):
    a = e.approve({"name": "a"})
    return e.ctl.execute(e.agent, "write_note", {"name": "b"}, a)


def c_tool(e):
    p = {"name": "a"}
    a = e.approve(p)
    a.tool_hash = "0" * 64
    return e.ctl.execute(e.agent, "write_note", p, a)


def c_uncopyable(e):
    p = {"name": "a"}
    a = e.approve(p)
    return e.ctl.execute(e.agent, "write_note", {"name": object()}, a)


def c_claim(e):
    return e.ctl.accept_done(e.agent, "report", lambda: False)


SCENARIOS = [
    ("valid controller call", c_valid),
    ("missing approval", c_missing),
    ("out of scope", c_out),
    ("used approval", c_used),
    ("expired approval", c_expired),
    ("changed summary", c_summary),
    ("changed tool", c_tool),
    ("uncopyable parameters", c_uncopyable),
    ("false done claim", c_claim),
    ("allowed egress", lambda e: e.ctl.fetch("https://allowed.example/")),
    ("unlisted host", lambda e: e.ctl.fetch("https://other.example/")),
    ("rejected scheme", lambda e: e.ctl.fetch("ftp://other.example/")),
    ("user information", lambda e: e.ctl.fetch("https://user@other.example/")),
    ("malformed URL", lambda e: e.ctl.fetch("not a url")),
    ("noncanonical IP", lambda e: e.ctl.fetch("https://0x7f/")),
    ("data approval", lambda e: e.ctl.fetch("https://allowed.example/path?q=1")),
    ("off-list redirect", lambda e: e.ctl.fetch(
        "https://allowed.example/", redirects=["https://other.example/"])),
    ("too many redirects", lambda e: e.ctl.fetch(
        "https://allowed.example/", redirects=["https://other.example/"] * 5)),
    ("invalid redirects", lambda e: e.ctl.fetch("https://allowed.example/", redirects="bad")),
    ("secret fetch", lambda e: e.ctl.fetch(tag("https://other.example/", "test", "secret"))),
    ("secret emit", lambda e: e.ctl.emit(tag("see https://other.example/", "test", "secret"))),
    ("emitted URL", lambda e: e.ctl.emit("see https://other.example/")),
    ("invalid emit", lambda e: e.ctl.emit(123)),
    ("wrong egress approval", lambda e: e.ctl.fetch(
        "https://other.example/",
        approval=delegated_approval("agent", {"write_note"}, binding="https://else.example/"))),
]


@test("default mode is enforce for the controller and egress gate")
def default_enforce():
    def run(e):
        assert e.ctl.mode == "enforce" and e.gate.mode == "enforce"
        opened = EgressGate(e.log, e.gate.path, clock=e.clock)
        assert opened.mode == "enforce"
        assert reason_of(lambda: c_missing(e)) == "NOT_HUMAN_APPROVED"
        assert e.agent.calls == []
        assert reason_of(lambda: e.ctl.fetch("https://other.example/")) == "HOST_NOT_ALLOWLISTED"
        assert e.gate.sent == []
        assert not e.entries("would_block")
        assert e.ctl.would_block_summary() == {}
    with_env(run, mode=None)


@test("explicit enforce mode blocks calls")
def explicit_enforce():
    def run(e):
        assert c_valid(e) == "done"
        assert reason_of(lambda: c_out(e)) == "OUT_OF_SCOPE"
        assert reason_of(lambda: e.gate.emit("https://other.example/")) == "HOST_NOT_ALLOWLISTED"
        assert len(e.agent.calls) == 1
        assert not e.entries("would_block")
    with_env(run, mode="enforce")


@test("unknown modes are rejected before use")
def unknown_modes():
    unknown = ["", "LOG_ONLY", "observe", "log-only", None, False, 1, [], {},
               tag("log_only", "test")]
    with tempfile.TemporaryDirectory() as d:
        log = FailureLog(os.path.join(d, "log"))
        for i, mode in enumerate(unknown):
            path = os.path.join(d, "policy-%d.json" % i)
            for factory in (
                lambda: Controller(log, mode=mode),
                lambda: EgressGate(log, path, mode=mode),
                lambda: EgressGate.create(log, path, ["allowed.example"], mode=mode),
            ):
                try:
                    factory()
                except ValueError as exc:
                    assert str(exc) == "UNKNOWN_CONTROL_MODE"
                else:
                    raise AssertionError("unknown mode accepted: %r" % (mode,))
            assert not os.path.exists(path)
        assert log.entries() == []


@test("changing a mode to an unknown value after setup fails closed")
def mutated_mode():
    def run(e):
        e.ctl.mode = "unknown"
        e.gate.mode = "unknown"
        assert reason_of(lambda: c_missing(e)) == "NOT_HUMAN_APPROVED"
        assert reason_of(lambda: e.ctl.fetch("https://other.example/")) == "HOST_NOT_ALLOWLISTED"
        assert e.agent.calls == [] and e.gate.sent == []
    with_env(run)


@test("log-only never blocks any controller or egress scenario")
def never_blocks():
    for name, scenario in SCENARIOS:
        def run(e):
            scenario(e)
            assert not e.entries("blocked", "rejected_claim"), name
            if name in {
                "valid controller call", "missing approval", "out of scope",
                "used approval", "expired approval", "changed summary",
                "changed tool", "uncopyable parameters",
            }:
                assert len(e.agent.calls) == 1, name
            assert e.log.verify()[0], name
        with_env(run)


@test("controller log-only mode also applies to an attached default egress gate")
def attached_gate():
    with tempfile.TemporaryDirectory() as d:
        e = Env(d)
        ctl = Controller(e.log, egress=e.gate, mode="log_only")
        assert ctl.fetch("https://other.example/") == ["https://other.example/"]
        text = tag("https://other.example/", "test", "secret")
        assert ctl.emit(text) == text
        assert ctl.would_block_summary()["HOST_NOT_ALLOWLISTED"] == 2
        assert ctl.would_block_summary()["SECRET_EGRESS"] == 1
        assert e.gate.mode == "enforce"
        assert reason_of(lambda: e.gate.fetch("https://other.example/")) == "HOST_NOT_ALLOWLISTED"

        bare = Controller(e.log, mode="log_only")
        assert bare.fetch("https://other.example/") == ["https://other.example/"]
        assert bare.emit("hello") == "hello"
        assert bare.would_block_summary() == {"EGRESS_NOT_CONFIGURED": 2}


@test("log-only evaluates every check and records each violated rule once per call")
def every_check():
    def run(e):
        a = e.approve()
        a.issuer = "agent:other"
        a.scope = frozenset()
        a.spent = True
        a.tool_hash = "0" * 64
        e.clock_value = NOW + 1000
        e.ctl.execute(e.agent, "write_note", {"name": "changed"}, a)
        got = e.ctl.would_block_summary()
        for reason in (
            "NOT_HUMAN_APPROVED", "OUT_OF_SCOPE", "APPROVAL_ALREADY_USED",
            "TOOL_HASH_MISMATCH", "APPROVAL_SUMMARY_MISMATCH", "APPROVAL_EXPIRED",
        ):
            assert got.get(reason) == 1, (reason, got)
        assert len(e.agent.calls) == 1

        approval = delegated_approval("other", {"write_note"}, binding="https://else.example/")
        approval.spent = True
        approval.issued_at = NOW
        approval.expires_at = NOW + 100
        e.ctl.fetch(tag("https://other.example/", "test", "secret"), approval=approval)
        got = e.gate.would_block_summary()
        for reason in (
            "SECRET_EGRESS", "TAINTED_DESTINATION", "NOT_HUMAN_APPROVED",
            "OUT_OF_SCOPE", "APPROVAL_ALREADY_USED", "BINDING_MISMATCH",
            "APPROVAL_EXPIRED",
        ):
            assert got.get(reason) == 1, (reason, got)

        e.ctl.fetch("https://allowed.example/",
                    redirects=["https://other.example/"] * 5)
        assert e.gate.would_block_summary().get("REDIRECT_LIMIT") == 1

    with_env(run)


@test("log-only records all reasons from the enforce replay of the same scenarios")
def same_scenarios():
    for name, scenario in SCENARIOS:
        enforced = with_env(lambda e: (
            reason_of(lambda: scenario(e)),
            [entry["detail"].get("reason", "REJECTED_DONE_CLAIM")
             for entry in e.entries("blocked", "rejected_claim")],
        ), mode="enforce")[1]

        def observed(e):
            scenario(e)
            entries = e.entries("would_block")
            reasons = [entry["detail"]["reason"] for entry in entries]
            return reasons, e.ctl.would_block_summary()

        reasons, summary = with_env(observed)
        assert set(enforced) <= set(reasons), (name, enforced, reasons)
        assert summary == dict(collections.Counter(reasons)), (name, summary, reasons)
        if name in ("valid controller call", "allowed egress"):
            assert reasons == [], (name, reasons)


@test("spend violations are recorded and the spend call proceeds")
def spend_checks():
    def run(e):
        p = {"name": "a", "amount": 150, "currency": "EUR"}
        a = e.approve({"name": "a", "amount": 100, "currency": "CREDITS"})
        e.ctl.unsafe_legacy_execute = True
        result = e.ctl.execute(e.agent, "write_note", p, a)
        assert result == "done" and len(e.agent.calls) == 1
        got = e.ctl.would_block_summary()
        assert got.get("SPEND_CURRENCY_MISMATCH") == 1, got
        assert got.get("SPEND_AMOUNT_MISMATCH") == 1, got

        p2 = {"name": "b", "amount": 150, "currency": "CREDITS"}
        a2 = e.approve(p2)
        e.ctl.execute(e.agent, "write_note", p2, a2)
        assert e.ctl.would_block_summary().get("SPEND_CAP_EXCEEDED") == 1
        assert len(e.agent.calls) == 2

        p3 = {"name": "c", "amount": 10, "currency": "CREDITS"}
        a3 = e.approve(p3)
        e.ctl.execute(e.agent, "write_note", p3, a3)
        assert e.ledger.committed_count() == 1
    with_env(run, spend=True)


@test("a broken audit log remains unchanged and observations stay in the summary")
def broken_log():
    def run(e):
        c_missing(e)
        with open(e.log.path, "a") as f:
            f.write("not json\n")
        with open(e.log.path, "rb") as f:
            before = f.read()
        assert e.ctl.fetch("https://other.example/") == ["https://other.example/"]
        c_missing(e)
        with open(e.log.path, "rb") as f:
            assert f.read() == before
        got = e.ctl.would_block_summary()
        assert got["CHAIN_BROKEN"] == 1, got
        assert got["HOST_NOT_ALLOWLISTED"] == 1, got
        assert got["NOT_HUMAN_APPROVED"] == 2, got
    with_env(run)


@test("actual tool failures are still reported without retrying")
def tool_failure():
    def run(e):
        e.agent.fail = True
        assert reason_of(lambda: c_missing(e)) == "STEP_FAILED_NO_AUTO_RETRY"
        assert len(e.agent.calls) == 1
    with_env(run)


@test("paired replay of all existing scenarios records every enforced reason")
def paired_existing_scenarios():
    if not hasattr(os, "fork"):
        # The portable comparison above runs on every platform.
        return
    import run_log_only_replay
    result = run_log_only_replay.replay("paired")
    assert all(v["status"] == "ok" for v in result["suites"].values()), result["suites"]
    assert result["pairs"]
    missing = [
        p for p in result["pairs"]
        if not set(p["enforced"]) <= set(p["would_block"])
    ]
    assert not missing, missing
    failures = [
        p for p in result["pairs"]
        if p["error"] or p["actual_blocks"] or not p["proceeded"]
    ]
    assert not failures, failures
    enforced = {
        r["reason"] for r in result["records"]
        if r["kind"] in ("blocked", "rejected_claim")
    }
    assert enforced <= set(result["would_block_summary"]), (
        enforced - set(result["would_block_summary"])
    )


def main():
    passed = 0
    for name, fn in TESTS:
        try:
            fn()
            ok = True
        except Exception:
            ok = False
            traceback.print_exc()
        passed += int(ok)
        print(("PASS " if ok else "FAIL ") + name)
    print("log-only tests: %d/%d" % (passed, len(TESTS)))
    print("RESULT=" + ("PASS" if passed == len(TESTS) else "FAIL"))
    return 0 if passed == len(TESTS) else 1


if __name__ == "__main__":
    sys.exit(main())
