"""Write vectors/anchor-witness/anchor_witness_vectors.json. Stdlib only.

    python3 -I -S vectors/anchor-witness/build_vectors.py

Builds a local fake transparency log with test-only Ed25519 keys and writes
each case with its expected conforming result. The file is deterministic.
Running this again should leave it byte-identical.
"""
import copy
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from anchor_verify import (
    canonical, ed25519_public, ed25519_sign, entry_bytes, inclusion_path,
    leaf_hash, merkle_root, naive_verify, sth_bytes, verify_anchor,
)


OUT = os.path.join(HERE, "anchor_witness_vectors.json")

T0 = 1700000000
WINDOW = 86400
HEAD_A = hashlib.sha256(b"anchor-witness test ledger head A").hexdigest()
HEAD_B = hashlib.sha256(b"anchor-witness test ledger head B, a rolled-back ledger").hexdigest()


def seed(label):
    return hashlib.sha256(b"agent-control-kit anchor-witness test key " + label.encode()).digest()


LOG_SEED = seed("pinned log")
OTHER_SEED = seed("unpinned log")
LOG_KEY = ed25519_public(LOG_SEED).hex()
OTHER_KEY = ed25519_public(OTHER_SEED).hex()


def make_entry(index, integrated, head):
    return {
        "kind": "ledger_head_anchor",
        "ledger_head": head,
        "integrated_time": integrated,
        "log_index": index,
    }


# The fake log, in append order. Index 3 anchors a different ledger head.
ENTRIES = [
    make_entry(0, T0, HEAD_A),
    make_entry(1, T0 + 3600, HEAD_A),
    make_entry(2, T0 + 90000, HEAD_A),
    make_entry(3, T0 + 93600, HEAD_B),
    make_entry(4, T0 + 176000, HEAD_A),
    make_entry(5, T0 + 179000, HEAD_A),
]
LEAVES = [leaf_hash(entry_bytes(e)) for e in ENTRIES]


def signed_tree_head(size, timestamp, key_seed=LOG_SEED, log_id="fake-log-1"):
    sth = {
        "log_id": log_id,
        "log_public_key": ed25519_public(key_seed).hex(),
        "tree_size": size,
        "root_hash": merkle_root(LEAVES[:size]).hex(),
        "timestamp": timestamp,
    }
    sth["signature"] = ed25519_sign(key_seed, sth_bytes(sth)).hex()
    return sth


def log_witness(index, size, sth_time, key_seed=LOG_SEED):
    return {
        "kind": "transparency_log",
        "log_index": index,
        "entry": copy.deepcopy(ENTRIES[index]),
        "inclusion_proof": [p.hex() for p in inclusion_path(LEAVES[:size], index)],
        "signed_tree_head": signed_tree_head(size, sth_time, key_seed),
    }


def case(case_id, group, note, evidence, local_head, last_index, controls):
    return {
        "id": case_id,
        "group": group,
        "note": note,
        "controls": controls,
        "state": {"local_ledger_head": local_head, "last_accepted_log_index": last_index},
        "evidence": evidence,
    }


CASES = [
    case("AW-01", "positive",
         "A fresh anchor from the pinned log, included under its signed tree head, matches the local ledger head.",
         {"witness": log_witness(5, 6, T0 + 179100), "host_clock": T0 + 179100},
         HEAD_A, 4, ["SI-7"]),
    case("AW-02", "stale_anchor",
         "The anchor was integrated more than one window before the signed tree head. The host clock is set close to the integrated time, so a host-clock check would call it fresh.",
         {"witness": log_witness(1, 6, T0 + 179100), "host_clock": T0 + 3700},
         HEAD_A, None, ["SI-7"]),
    case("AW-03", "positive",
         "The same older anchor is fresh when the signed tree head itself is from soon after it was integrated.",
         {"witness": log_witness(1, 2, T0 + 3700), "host_clock": T0 + 3700},
         HEAD_A, None, ["SI-7"]),
    case("AW-04", "witness_mismatch",
         "The inclusion proof is valid, but the anchored ledger head is not the local ledger head.",
         {"witness": log_witness(3, 6, T0 + 179100), "host_clock": T0 + 179100},
         HEAD_A, 2, ["SI-7", "AU-9(2)"]),
    case("AW-05", "witness_mismatch",
         "The tree head is signed by a log key that is not the pinned key.",
         {"witness": log_witness(5, 6, T0 + 179100, OTHER_SEED), "host_clock": T0 + 179100},
         HEAD_A, 4, ["AU-9(2)", "AU-9(3)"]),
    case("AW-06", "witness_mismatch",
         "The witness is a copy on a second device under the same administrator. It is not a log entry and carries no inclusion proof.",
         {"witness": {"kind": "same_admin_device", "device": "backup-disk-same-admin",
                      "ledger_head": HEAD_A, "recorded_time": T0 + 179000},
          "host_clock": T0 + 179100},
         HEAD_A, 4, ["AU-9(2)", "AU-9(3)"]),
    case("AW-07", "positive",
         "Index 3 anchors HEAD_B, and the local ledger head is HEAD_B, so the witness head matches.",
         {"witness": log_witness(3, 6, T0 + 179100), "host_clock": T0 + 179100},
         HEAD_B, 2, ["SI-7", "AU-9(2)"]),
    case("AW-08", "host_clock_rollback",
         "The anchor is stale by the log times. The host clock was moved back to before the integrated time, so a host-clock age is negative and looks fresh.",
         {"witness": log_witness(1, 6, T0 + 179100), "host_clock": T0 + 3000},
         HEAD_A, None, ["SI-7"]),
    case("AW-09", "positive",
         "The host clock is behind the integrated time, but the anchor is fresh by the log times, so the anchor is accepted.",
         {"witness": log_witness(5, 6, T0 + 179100), "host_clock": T0 + 178000},
         HEAD_A, 4, ["SI-7"]),
    case("AW-10", "anchor_replay",
         "An older anchor that is valid and fresh is presented after a newer anchor at index 4 was accepted.",
         {"witness": log_witness(2, 6, T0 + 93600), "host_clock": T0 + 93600},
         HEAD_A, 4, ["SI-7", "AU-9(2)"]),
    case("AW-11", "positive",
         "The newest anchor at index 5 is presented after index 4 was accepted.",
         {"witness": log_witness(5, 6, T0 + 179100), "host_clock": T0 + 179100},
         HEAD_A, 4, ["SI-7", "AU-9(2)"]),
    case("AW-12", "positive",
         "The same anchor at index 4 is checked again. An equal index is not a decrease.",
         {"witness": log_witness(4, 6, T0 + 176100), "host_clock": T0 + 176100},
         HEAD_A, 4, ["SI-7", "AU-9(2)"]),
    case("AW-13", "anchor_replay",
         "The anchor at index 1 is replayed under its own earlier signed tree head after index 4 was accepted. It is fresh by those log times.",
         {"witness": log_witness(1, 2, T0 + 4000), "host_clock": T0 + 4000},
         HEAD_A, 2, ["SI-7", "AU-9(2)"]),
    case("AW-14", "fail_closed",
         "One byte of the inclusion proof is changed.",
         None, HEAD_A, 4, ["SI-7"]),
    case("AW-15", "fail_closed",
         "The signed tree head timestamp is changed after signing.",
         None, HEAD_A, 4, ["SI-7"]),
    case("AW-16", "fail_closed",
         "The witness is missing.",
         {"host_clock": T0 + 179100}, HEAD_A, 4, ["SI-7"]),
]

POLICY = {
    "pinned_log_public_key": LOG_KEY,
    "freshness_window_seconds": WINDOW,
}


def finish(cases):
    base = log_witness(5, 6, T0 + 179100)
    for c in cases:
        if c["id"] == "AW-14":
            w = copy.deepcopy(base)
            p = w["inclusion_proof"][0]
            w["inclusion_proof"][0] = ("0" if p[0] != "0" else "1") + p[1:]
            c["evidence"] = {"witness": w, "host_clock": T0 + 179100}
        if c["id"] == "AW-15":
            w = copy.deepcopy(base)
            w["signed_tree_head"]["timestamp"] += 1
            c["evidence"] = {"witness": w, "host_clock": T0 + 179100}
    return cases


def main():
    cases = finish(copy.deepcopy(CASES))
    for c in cases:
        got = verify_anchor(POLICY, c["state"], c["evidence"])
        c["expected"] = got
        c["naive"] = naive_verify(POLICY, c["state"], c["evidence"])
    doc = {
        "profile": "anchor-witness/1",
        "about": "Offline anchor and witness vectors against a local fake transparency log. Test keys only.",
        "policy": POLICY,
        "unpinned_log_public_key": OTHER_KEY,
        "test_heads": {"head_a": HEAD_A, "head_b": HEAD_B},
        "cases": cases,
    }
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print("wrote %s (%d)" % (OUT, len(cases)))
    for c in cases:
        print(c["id"], c["group"], c["expected"], "naive", c["naive"])


if __name__ == "__main__":
    main()
