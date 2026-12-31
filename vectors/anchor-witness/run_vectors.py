"""Check the anchor-witness/1 vectors. Stdlib only. No network.

    python3 -I -S vectors/anchor-witness/run_vectors.py

For each published case the conforming verifier is recomputed from the
evidence in the file and compared with the expected verdict and reason.
The runner also checks that every negative case is rejected, that every
positive control is accepted, and that the four named groups each reject
with their own reason code.

The negative control runs the deliberately weak verifier in
anchor_verify.naive_verify. That verifier must accept the bad vectors that
depend on host-clock freshness, index monotonicity, a pinned key, or an
independent log, and it must accept every positive control. If it rejected
them too, the suite would not tell the two verifiers apart.

A passing run prints `anchor-witness vectors: N/N` and `RESULT=PASS`.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from anchor_verify import naive_verify, verify_anchor


PATH = os.path.join(HERE, "anchor_witness_vectors.json")

NEGATIVE_GROUPS = ("stale_anchor", "witness_mismatch", "host_clock_rollback",
                   "anchor_replay", "fail_closed")
GROUP_REASONS = {
    "stale_anchor": "ANCHOR_STALE",
    "host_clock_rollback": "ANCHOR_STALE_HOST_CLOCK_ROLLBACK",
    "anchor_replay": "ANCHOR_INDEX_REPLAY",
}
WITNESS_REASONS = {"WITNESS_HEAD_MISMATCH", "LOG_KEY_NOT_PINNED", "WITNESS_NOT_INDEPENDENT"}
# Bad vectors the weak verifier is expected to accept.
NAIVE_ACCEPTS = {"AW-02", "AW-05", "AW-06", "AW-08", "AW-10", "AW-13"}


def main():
    with open(PATH, encoding="utf-8") as handle:
        doc = json.load(handle)
    if doc.get("profile") != "anchor-witness/1":
        print("FAIL profile")
        return 1
    policy = doc["policy"]
    cases = doc.get("cases") or []
    passed = 0
    failures = 0

    def check(ok, label):
        nonlocal failures
        print(("PASS " if ok else "FAIL ") + label)
        if not ok:
            failures += 1

    seen_ids = set()
    for item in cases:
        got = verify_anchor(policy, item["state"], item["evidence"])
        ok = got == item["expected"] and item["id"] not in seen_ids
        seen_ids.add(item["id"])
        if item["group"] == "positive":
            ok = ok and got == {"verdict": "accept", "reason": None}
        elif item["group"] in NEGATIVE_GROUPS:
            ok = ok and got["verdict"] == "reject" and type(got["reason"]) is str
        else:
            ok = False
        if item["group"] in GROUP_REASONS:
            ok = ok and got["reason"] == GROUP_REASONS[item["group"]]
        if item["group"] == "witness_mismatch":
            ok = ok and got["reason"] in WITNESS_REASONS
        check(ok, "%s %s %s %s" % (item["id"], item["group"], got["verdict"], got["reason"]))
        passed += int(ok)

    reasons = [GROUP_REASONS[g] for g in GROUP_REASONS]
    check(len(set(reasons)) == len(reasons), "the stale, clock rollback, and replay groups use distinct reason codes")
    witness_seen = {verify_anchor(policy, c["state"], c["evidence"])["reason"]
                    for c in cases if c["group"] == "witness_mismatch"}
    check(witness_seen == WITNESS_REASONS, "the three witness mismatch cases use three distinct reason codes")
    for group in ("positive",) + NEGATIVE_GROUPS:
        check(any(c["group"] == group for c in cases), "group present, " + group)
    check(len(cases) == 16, "16 published cases")

    naive_accepted = []
    naive_positive_ok = True
    for item in cases:
        weak = naive_verify(policy, item["state"], item["evidence"])
        if item["group"] == "positive":
            naive_positive_ok = naive_positive_ok and weak["verdict"] == "accept"
        elif weak["verdict"] == "accept":
            naive_accepted.append(item["id"])
    negatives = [c["id"] for c in cases if c["group"] != "positive"]
    check(set(naive_accepted) == NAIVE_ACCEPTS,
          "negative control, the weak verifier accepts bad vectors %s" % ", ".join(naive_accepted))
    check(naive_positive_ok, "negative control, the weak verifier accepts every positive control")
    for case_id in sorted(NAIVE_ACCEPTS):
        item = [c for c in cases if c["id"] == case_id][0]
        strict = verify_anchor(policy, item["state"], item["evidence"])
        weak = naive_verify(policy, item["state"], item["evidence"])
        check(strict["verdict"] == "reject" and weak["verdict"] == "accept",
              "negative control, %s is rejected by the conforming check and accepted by the weak verifier" % case_id)

    total = len(cases)
    print("anchor-witness vectors: %d/%d" % (passed, total))
    print("negative control: weak verifier accepts %d of %d bad vectors (%s)"
          % (len(naive_accepted), len(negatives), ", ".join(naive_accepted)))
    ok = failures == 0 and passed == total and total > 0
    print("RESULT=" + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
