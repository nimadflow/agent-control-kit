#!/usr/bin/env python3
"""Run the pqc-readiness/1 vectors. Standard library only. No network."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_vectors
import pqc_check

PATH = os.path.join(HERE, "pqc_readiness_vectors.json")
EXPECTED_COUNT = 98
ACCEPTED = {"PQC_READY", "INTERIM_OK", "NOT_LISTED"}


def naive_check(path):
    """Deliberately weak comparison: trust any declaration that mentions a PQC name."""
    text = json.dumps(path).upper()
    if "ML-DSA" in text or "ML-KEM" in text or "SLH-DSA" in text:
        return "PQC_READY"
    return pqc_check.check_path(path)["status"]


def cli(content):
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "inventory.json")
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", os.path.join(HERE, "pqc_check.py"), p],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        return proc.returncode, proc.stdout


def main():
    failures = 0

    def check(ok, label):
        nonlocal failures
        if not ok:
            failures += 1
            print("FAIL " + label)
        return ok

    with open(PATH, encoding="utf-8") as f:
        doc = pqc_check.load_json(f)
    check(doc.get("profile") == "pqc-readiness/1", "profile")
    cases = doc.get("cases") or []
    passed = 0
    seen = set()
    for c in cases:
        original = copy.deepcopy(c["path"])
        got = pqc_check.check_path(c["path"])
        ok = got == c["expected"] and c["id"] not in seen and c["path"] == original
        seen.add(c["id"])
        if c["group"] in ("listed",):
            ok = ok and got["status"] == "PQC_NOT_READY"
        if c["group"] == "positive":
            ok = ok and got["status"] in ("PQC_READY", "INTERIM_OK")
        if check(ok, "%s %s: got %r, expected %r" % (c["id"], c["description"], got, c["expected"])):
            passed += 1
    check(len(cases) == EXPECTED_COUNT, "published case count")
    for group in ("positive", "listed", "downgrade", "scope", "fail_closed", "priority", "nist_transition"):
        check(any(c["group"] == group for c in cases), "group present, " + group)

    with open(PATH, "rb") as f:
        check(f.read() == build_vectors.encoded(), "published vectors match the builder")

    # The weak comparison model must differ on downgrade and misleading-name cases.
    distinguished = []
    for c in cases:
        if c["group"] in ("downgrade", "fail_closed") and c["expected"]["status"] not in ACCEPTED:
            if naive_check(c["path"]) == "PQC_READY":
                distinguished.append(c["id"])
    check(len(distinguished) >= 5, "weak comparison model is distinguishable")

    # Removing the post-quantum component from every hybrid must lose PQC_READY.
    mutations = 0
    for c in cases:
        p = c["path"]
        if c["group"] == "positive" and "hybrid" in p:
            changed = copy.deepcopy(p)
            changed["hybrid"]["require_all"] = False
            check(pqc_check.check_path(changed)["status"] == "PQC_NOT_READY",
                  c["id"] + " optional post-quantum component")
            changed = copy.deepcopy(p)
            changed["algorithm"] = changed.pop("hybrid")["components"][0]
            check(pqc_check.check_path(changed)["status"] == "PQC_NOT_READY",
                  c["id"] + " stripped post-quantum component")
            mutations += 1
    check(mutations == 4, "hybrid mutation count")

    # Every standardized SLH-DSA and ML parameter set is recognized.
    for family in ("SHA2", "SHAKE"):
        for bits in (128, 192, 256):
            for speed in ("s", "f"):
                alg = "SLH-DSA-%s-%d%s" % (family, bits, speed)
                check(pqc_check.check_path({"purpose": "signature", "algorithm": alg})["status"] == "PQC_READY", alg)

    good = {"paths": [{"id": "a", "purpose": "signature", "algorithm": "ML-DSA-65"}]}
    bad = {"paths": [{"id": "a", "purpose": "signature", "algorithm": "Ed25519"}]}
    unknown = {"paths": [{"id": "a", "purpose": "signature", "algorithm": "unknown"}]}
    code, out = cli(json.dumps(good))
    check(code == 0 and json.loads(out)["results"][0]["status"] == "PQC_READY", "CLI accepts ML-DSA")
    code, out = cli(json.dumps(bad))
    check(code == 1 and json.loads(out)["results"][0]["status"] == "PQC_NOT_READY", "CLI flags Ed25519")
    check(cli(json.dumps(unknown))[0] == 1, "CLI flags unknown algorithm")
    for raw in ("not json", "{}", '{"paths": []}',
                '{"paths":[{"purpose":"signature","algorithm":"Ed25519","algorithm":"ML-DSA-65"}]}'):
        check(cli(raw)[0] == 2, "CLI rejects invalid input " + raw)

    sums = os.path.join(HERE, "SHA256SUMS.txt")
    listed = set()
    if os.path.isfile(sums):
        with open(sums, encoding="utf-8") as f:
            for line in f:
                digest, _, name = line.rstrip("\n").partition("  ")
                listed.add(name)
                target = os.path.join(HERE, name)
                ok = os.path.isfile(target)
                if ok:
                    with open(target, "rb") as g:
                        ok = hashlib.sha256(g.read()).hexdigest() == digest
                check(ok, "checksum " + name)
    check(listed == {"README.md", "build_vectors.py", "pqc_check.py",
                     "pqc_readiness_vectors.json", "run_vectors.py"}, "checksum coverage")

    boundaries = [
        ({"purpose": "signature", "algorithm": "Ed25519", "as_of": "2027-12-31"}, "deprecated"),
        ({"purpose": "signature", "algorithm": "Ed25519", "as_of": "2028-01-01"}, "disallowed"),
        ({"purpose": "signature", "algorithm": "Ed25519", "as_of": "2028-01-01", "legacy_verification": True}, "legacy_exception"),
        ({"purpose": "key_exchange", "algorithm": "X25519", "as_of": "2027-01-01"}, "deprecated"),
        ({"purpose": "signature", "algorithm": "RSA", "as_of": "2028-12-31"}, "approved"),
        ({"purpose": "signature", "algorithm": "RSA", "as_of": "2029-01-01"}, "deprecated"),
        ({"purpose": "signature", "algorithm": "RSA", "as_of": "2033-01-01"}, "planned_disallowed"),
        ({"purpose": "signature", "algorithm": "P-384", "as_of": "2028-12-31"}, "approved"),
        ({"purpose": "signature", "algorithm": "P-384", "as_of": "2029-01-01"}, "deprecated"),
        ({"purpose": "key_exchange", "algorithm": "IKE-group-22"}, "disallowed"),
        ({"purpose": "signature", "algorithm": "ML-DSA-65"}, "approved"),
        ({"purpose": "signature", "algorithm": "DSA"}, "review_required"),
    ]
    for path, status in boundaries:
        got = pqc_check.check_path(path)["nist_transition"]["status"]
        check(got == status, "NIST boundary %s: got %s, expected %s" % (path, got, status))

    print("pqc-readiness vectors: %d/%d" % (passed, len(cases)))
    print("RESULT=%s" % ("PASS" if failures == 0 else "FAIL"))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
