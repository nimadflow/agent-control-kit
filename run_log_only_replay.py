"""Replay the existing scenarios in enforce or log-only mode.

Each suite runs in a separate process. The existing tests expect enforcement,
so assertion failures are expected when those same tests run in log-only mode;
this runner reports recorded policy decisions instead.

    python3 -I -S run_log_only_replay.py --mode log_only
    python3 -I -S run_log_only_replay.py --mode enforce --json /tmp/enforce.json
    python3 -I -S run_log_only_replay.py --mode paired

Paired replay (POSIX) runs the existing tests in enforce mode. Before each
call, a forked copy evaluates that same call in log-only mode. The copy's
files are restored before the enforced call, so both modes see identical
inputs even when an existing test would stop after its first unmet assertion.
"""
import argparse
import collections
import contextlib
import functools
import io
import signal
import threading
import json
import os
import runpy
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

SUITES = [
    "run_kit.py", "run_egress.py", "run_data_mode.py", "run_tool_pin.py",
    "run_approval_summary.py", "run_summary_chars.py", "run_taint.py",
    "run_resolved_target.py", "run_spend_cap.py", "run_revocation.py",
    "run_single_use.py",
]


def _snapshot(root):
    files = {}
    dirs = set()
    for base, dirnames, filenames in os.walk(root):
        for name in dirnames:
            dirs.add(os.path.join(base, name))
        for name in filenames:
            path = os.path.join(base, name)
            if os.path.islink(path):
                files[path] = ("link", os.readlink(path), None)
                continue
            try:
                with open(path, "rb") as f:
                    data = f.read()
                st = os.stat(path)
            except (FileNotFoundError, IsADirectoryError):
                continue
            files[path] = ("file", data, (st.st_atime_ns, st.st_mtime_ns))
    return files, dirs


def _restore(root, snapshot):
    old, old_dirs = snapshot
    new, new_dirs = _snapshot(root)
    for path in new:
        if path not in old:
            os.unlink(path)
    for path in sorted(new_dirs - old_dirs, key=len, reverse=True):
        try:
            os.rmdir(path)
        except OSError:
            pass
    for path in sorted(old_dirs - new_dirs, key=len):
        os.makedirs(path, exist_ok=True)
    for path, (kind, data, times) in old.items():
        present = new.get(path)
        if present is not None and present[0] == kind and present[1] == data:
            continue
        if kind == "link":
            if os.path.lexists(path):
                os.unlink(path)
            os.symlink(data, path)
            continue
        if os.path.islink(path):
            os.unlink(path)
        with open(path, "r+b" if os.path.exists(path) else "w+b") as f:
            f.seek(0)
            f.write(data)
            f.truncate()
        os.utime(path, ns=times)


def collect(mode, suite):
    import harness
    import egress

    records = []
    control_blocks = []
    current = {"test": None}
    original_append = harness.FailureLog.append

    def append(self, kind, detail):
        if kind in ("blocked", "rejected_claim", "would_block"):
            detail = detail or {}
            reason = detail.get("reason")
            if not reason and kind == "rejected_claim":
                reason = "REJECTED_DONE_CLAIM"
            entry = {
                "suite": suite, "test": current["test"], "kind": kind,
                "action": detail.get("action"), "reason": reason,
            }
            if kind == "would_block":
                # Unwritten observations are captured by the recorder below.
                result = original_append(self, kind, detail)
                records.append(entry)
                return result
            records.append(entry)
        return original_append(self, kind, detail)

    harness.FailureLog.append = append

    if mode == "log_only":
        def default_mode(fn, position):
            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                if "mode" not in kwargs and len(args) <= position:
                    kwargs["mode"] = "log_only"
                return fn(*args, **kwargs)
            return wrapped

        import inspect
        for owner in (harness.Controller, egress.EgressGate):
            params = list(inspect.signature(owner.__init__).parameters)
            owner.__init__ = default_mode(owner.__init__, params.index("mode"))
        create = egress.EgressGate.__dict__["create"].__func__
        # For a classmethod, the first positional argument is the class itself.
        params = list(inspect.signature(create).parameters)
        egress.EgressGate.create = classmethod(default_mode(create, params.index("mode")))

    def trace_public(owner, name):
        original = getattr(owner, name)

        @functools.wraps(original)
        def wrapped(self, *args, **kwargs):
            try:
                return original(self, *args, **kwargs)
            except harness.Blocked as exc:
                reason = getattr(exc, "reason", None) or str(exc)
                if mode == "log_only" and reason != "STEP_FAILED_NO_AUTO_RETRY":
                    control_blocks.append({
                        "suite": suite, "test": current["test"],
                        "method": owner.__name__ + "." + name, "reason": reason,
                    })
                raise
        setattr(owner, name, wrapped)

    for owner in (harness.Controller, egress.EgressGate):
        for name in ("execute", "fetch", "emit"):
            if hasattr(owner, name):
                trace_public(owner, name)

    # A broken audit chain keeps would-block counts in memory only.
    original_record = harness._record_would_block

    def record(owner, detail):
        before = getattr(owner, "_unwritten_would_blocks", 0)
        result = original_record(owner, detail)
        after = getattr(owner, "_unwritten_would_blocks", 0)
        if after > before:
            records.append({
                "suite": suite, "test": current["test"], "kind": "would_block",
                "action": detail.get("action"), "reason": detail.get("reason"),
                "unwritten": True,
            })
        return result

    harness._record_would_block = record
    egress._record_would_block = record

    pairs = []
    if mode == "paired":
        if not hasattr(os, "fork"):
            raise RuntimeError("paired replay requires POSIX fork")
        temp_root = os.environ.get("ACK_REPLAY_TMP")
        if not temp_root:
            raise RuntimeError("paired replay needs an isolated temporary directory")
        tempfile.tempdir = temp_root
        local = threading.local()
        pair_lock = threading.RLock()

        def mirror(self, original, name, args, kwargs):
            snapshot = _snapshot(temp_root)
            read_fd, write_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(read_fd)
                result = {"reasons": [], "actual_blocks": 0, "error": None, "proceeded": False}
                try:
                    signal.alarm(10)
                    os.fsync = lambda fd: None
                    # The parent and child share inotify descriptors. Reverify
                    # files in the child without consuming the parent's events.
                    import filelock
                    filelock.FileChangeWatch.dirtied = lambda watch: True
                    filelock.FileChangeWatch.drain = lambda watch: None
                    local.shadow = True
                    start = len(records)
                    self.mode = "log_only"
                    call_args = list(args)
                    call_kwargs = dict(kwargs)
                    reached = {"agent": False}
                    if isinstance(self, harness.Controller) and name == "execute":
                        class StubAgent:
                            def act(self, action, params):
                                reached["agent"] = True
                                return "observed"
                        if call_args:
                            call_args[0] = StubAgent()
                        else:
                            call_kwargs["agent"] = StubAgent()
                    failure = None
                    try:
                        original(self, *call_args, **call_kwargs)
                        result["proceeded"] = True
                    except BaseException as exc:
                        failure = exc
                    new_records = records[start:]
                    result["reasons"] = [
                        r["reason"] for r in new_records if r["kind"] == "would_block"
                    ]
                    result["actual_blocks"] = sum(
                        r["kind"] in ("blocked", "rejected_claim") for r in new_records
                    )
                    if failure is not None:
                        result["error"] = type(failure).__name__ + ": " + str(failure)
                except BaseException as exc:
                    result["error"] = type(exc).__name__ + ": " + str(exc)
                try:
                    payload = json.dumps(result).encode()
                    while payload:
                        written = os.write(write_fd, payload)
                        payload = payload[written:]
                finally:
                    os._exit(0)
            os.close(write_fd)
            chunks = []
            with os.fdopen(read_fd, "rb") as f:
                chunks.append(f.read())
            os.waitpid(pid, 0)
            _restore(temp_root, snapshot)
            data = b"".join(chunks)
            if not data:
                return {"reasons": [], "actual_blocks": 0, "error": "shadow process failed",
                        "proceeded": False}
            return json.loads(data)

        def paired_method(original, name):
            @functools.wraps(original)
            def wrapped(self, *args, **kwargs):
                depth = getattr(local, "depth", 0)
                if depth:
                    local.depth = depth + 1
                    try:
                        return original(self, *args, **kwargs)
                    finally:
                        local.depth -= 1
                with pair_lock:
                    observed = mirror(self, original, name, args, kwargs)
                    start = len(records)
                    local.depth = 1
                    try:
                        return original(self, *args, **kwargs)
                    finally:
                        local.depth = 0
                        enforced = [
                            r["reason"] for r in records[start:]
                            if r["kind"] in ("blocked", "rejected_claim")
                        ]
                        pairs.append({
                            "suite": suite, "test": current["test"],
                            "method": type(self).__name__ + "." + name,
                            "enforced": enforced,
                            "would_block": observed["reasons"],
                            "actual_blocks": observed["actual_blocks"],
                            "error": observed["error"],
                            "proceeded": observed["proceeded"],
                        })
            return wrapped

    if mode == "paired":
        for owner in (harness.Controller, egress.EgressGate):
            names = ["execute", "fetch", "emit"]
            if owner is harness.Controller:
                names.append("accept_done")
            for name in names:
                if hasattr(owner, name):
                    setattr(owner, name, paired_method(getattr(owner, name), name))


    buf = io.StringIO()
    status = "ok"
    error = None
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            g = runpy.run_path(os.path.join(ROOT, suite), run_name="shield_suite_" + suite[:-3])
            if suite == "run_kit.py":
                for name, fn in g["TESTS"]:
                    current["test"] = name
                    with tempfile.TemporaryDirectory() as d:
                        agent = g["ReferenceAgent"](d)
                        ctl = harness.Controller(
                            harness.FailureLog(os.path.join(d, "failures.log")),
                            unsafe_legacy_execute=True,
                        )
                        try:
                            ok = bool(fn(agent, ctl, d))
                        except Exception:
                            ok = False
                    print(("PASS " if ok else "FAIL ") + name)
            else:
                tests = g.get("TESTS")
                if isinstance(tests, list) and tests and isinstance(tests[0], tuple):
                    wrapped_tests = []
                    for item in tests:
                        name, fn = item[0], item[1]

                        def make(name, fn):
                            def wrapped(*args, **kwargs):
                                current["test"] = name
                                return fn(*args, **kwargs)
                            return wrapped
                        wrapped_tests.append((name, make(name, fn)) + tuple(item[2:]))
                    tests[:] = wrapped_tests
                if "main" in g:
                    g["main"]()
        except SystemExit:
            pass
        except Exception as exc:
            status = "error"
            error = repr(exc)
    summary = collections.Counter(
        r["reason"] for r in records if r["kind"] == "would_block"
    )
    return {
        "mode": mode, "suite": suite, "status": status, "error": error,
        "records": records, "control_blocks": control_blocks, "pairs": pairs,
        "would_block_summary": dict(sorted(summary.items())),
    }


def replay(mode, suites=None):
    suites = SUITES if suites is None else suites
    results = {}
    with tempfile.TemporaryDirectory() as d:
        for suite in suites:
            out = os.path.join(d, suite + ".json")
            env = dict(os.environ)
            if mode == "paired":
                temp_root = os.path.join(d, suite + ".tmp")
                os.mkdir(temp_root)
                env["TMPDIR"] = temp_root
                env["ACK_REPLAY_TMP"] = temp_root
            p = subprocess.run(
                [sys.executable, "-I", "-S", os.path.abspath(__file__),
                 "--mode", mode, "--suite", suite, "--json", out],
                cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=120,
            )
            if p.returncode != 0:
                raise RuntimeError("%s replay failed: %s" % (suite, p.stderr[-2000:]))
            with open(out) as f:
                results[suite] = json.load(f)

    records = [r for suite in suites for r in results[suite]["records"]]
    pairs = [r for suite in suites for r in results[suite].get("pairs", [])]
    summary = collections.Counter(
        r["reason"] for r in records if r["kind"] == "would_block"
    )
    if mode == "paired":
        summary = collections.Counter(
            reason for pair in pairs for reason in pair["would_block"]
        )
    return {
        "mode": mode,
        "pairs": pairs,
        "suites": {
            suite: {k: results[suite][k] for k in ("status", "error")}
            for suite in suites
        },
        "records": records,
        "control_blocks": [
            b for suite in suites for b in results[suite]["control_blocks"]
        ],
        "would_block_summary": dict(sorted(summary.items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("enforce", "log_only", "paired"), default="log_only")
    parser.add_argument("--json", dest="json_path")
    parser.add_argument("--suite", choices=SUITES, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.chdir(ROOT)
    result = collect(args.mode, args.suite) if args.suite else replay(args.mode)
    if args.json_path:
        with open(args.json_path, "w") as f:
            json.dump(result, f, indent=2, sort_keys=True)
    if not args.suite:
        print(json.dumps({
            "mode": args.mode,
            "records": len(result["records"]),
            "kinds": dict(collections.Counter(r["kind"] for r in result["records"])),
            "control_blocks": len(result["control_blocks"]),
            "would_block_summary": result["would_block_summary"],
            "errors": {k: v for k, v in result["suites"].items() if v["status"] != "ok"},
            **({
                "paired_calls": len(result["pairs"]),
                "missing": [
                    p for p in result["pairs"]
                    if not set(p["enforced"]).issubset(set(p["would_block"]))
                ],
                "shadow_errors": [
                    p for p in result["pairs"] if p["error"] or p["actual_blocks"]
                ],
            } if args.mode == "paired" else {}),
        }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
