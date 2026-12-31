#!/usr/bin/env python3
"""Build the deterministic pqc-readiness/1 vectors. No keys are used."""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "pqc_readiness_vectors.json")

NOT_READY = "PQC_NOT_READY"
READY = "PQC_READY"
INTERIM = "INTERIM_OK"
REVIEW = "REVIEW_REQUIRED"
NOT_LISTED = "NOT_LISTED"

L = "STATEMENT_ACCELERATED_MIGRATION"
I = "STATEMENT_MITIGATE_IMMEDIATELY"
N = "NIST_PQC_STANDARD"
T = "INTERIM_P384_P521"
H = "HYBRID_REQUIRES_ALL"
M = "METADATA_INVALID"

cases = []


def case(group, description, path, status, reason, priority=None):
    expected = {"status": status, "reason": reason}
    if reason != M:
        expected["priority"] = priority if priority else default_priority(status, reason)
    cases.append({
        "id": "PQC-%02d" % (len(cases) + 1),
        "group": group,
        "description": description,
        "path": path,
        "expected": expected,
    })


def default_priority(status, reason):
    if status in (READY, NOT_LISTED):
        return "NONE"
    if reason == I:
        return "IMMEDIATE"
    if status == INTERIM:
        return "PLAN"
    return "MEDIUM"


def single(group, purpose, algorithm, status, reason):
    case(group, "%s for %s" % (algorithm, purpose),
         {"purpose": purpose, "algorithm": algorithm}, status, reason)


def hybrid(group, purpose, components, status, reason, description, require_all=True, accepted=None):
    p = {"purpose": purpose, "hybrid": {"components": components, "require_all": require_all}}
    if accepted is not None:
        p["accepted_algorithms"] = accepted
    case(group, description, p, status, reason)


# Algorithms the statement names.
for alg in ("DSA", "ssh-dss"):
    single("listed", "signature", alg, NOT_READY, I)
for alg in ("IKE-group-22", "IKE-group-23", "IKE-group-24"):
    single("listed", "key_exchange", alg, NOT_READY, I)
for alg in ("BLS12-381", "BN254", "pairing-based"):
    single("listed", "signature", alg, NOT_READY, I)
single("listed", "key_exchange", "pairing-based", NOT_READY, I)
for alg in ("ECDH P-256", "X25519", "ECDH secp256k1"):
    single("listed", "key_exchange", alg, NOT_READY, L)
for alg in ("ECDSA P-256", "Ed25519", "ES256", "secp256r1", "ed_25519", -7, -8):
    single("listed", "signature", alg, NOT_READY, L)

# Standardized post-quantum algorithms.
for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", -48, -49, -50):
    single("positive", "signature", alg, READY, N)
for alg in ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-128f"):
    single("positive", "signature", alg, READY, N)
for alg in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
    single("positive", "key_exchange", alg, READY, N)

hybrid("positive", "signature", ["Ed25519", "ML-DSA-65"], READY, H,
       "Ed25519 and ML-DSA-65, both required")
hybrid("positive", "signature", ["ECDSA P-256", "SLH-DSA-SHA2-128s"], READY, H,
       "ECDSA P-256 and SLH-DSA, both required")
hybrid("positive", "key_exchange", ["X25519", "ML-KEM-768"], READY, H,
       "X25519 and ML-KEM-768, both required")
hybrid("positive", "key_exchange", ["ECDH P-256", "ML-KEM-1024"], READY, H,
       "ECDH P-256 and ML-KEM-1024, both required")

# Interim classical curves.
for alg in ("P-384", "P-521", "ECDSA P-384", "ES512"):
    single("positive", "signature", alg, INTERIM, T)
for alg in ("ECDH P-384", "ECDHE-P-521"):
    single("positive", "key_exchange", alg, INTERIM, T)

# Weak or misleading hybrids and fallbacks.
hybrid("downgrade", "signature", ["Ed25519", "ML-DSA-65"], NOT_READY, "HYBRID_NOT_STRICT",
       "Hybrid verifier accepts either component alone", require_all=False)
hybrid("downgrade", "key_exchange", ["X25519", "ML-KEM-768"], NOT_READY, "HYBRID_NOT_STRICT",
       "Hybrid key exchange does not require both components", require_all=False)
case("downgrade", "ML-DSA-65 is primary but the verifier still accepts Ed25519 alone",
     {"purpose": "signature", "algorithm": "ML-DSA-65", "accepted_algorithms": ["Ed25519"]},
     NOT_READY, "CLASSICAL_FALLBACK_ACCEPTED")
case("downgrade", "P-384 is primary but the verifier still accepts DSA",
     {"purpose": "signature", "algorithm": "P-384", "accepted_algorithms": ["Ed25519", "DSA"]},
     NOT_READY, I)
case("downgrade", "ML-DSA-65 with another post-quantum alternative",
     {"purpose": "signature", "algorithm": "ML-DSA-65", "accepted_algorithms": ["SLH-DSA-SHA2-128s"]},
     READY, N)
hybrid("downgrade", "signature", ["Ed25519", "ECDSA P-256"], NOT_READY, L,
       "Two classical signatures do not make a post-quantum hybrid")
hybrid("downgrade", "signature", ["P-384", "P-521"], REVIEW, "HYBRID_WITHOUT_PQC",
       "Hybrid declaration with only interim curves")
hybrid("downgrade", "signature", ["DSA", "ML-DSA-65"], NOT_READY, I,
       "Hybrid retains DSA")
hybrid("downgrade", "signature", ["Ed25519", "ML-KEM-768"], REVIEW, "PURPOSE_MISMATCH",
       "A key encapsulation algorithm cannot be a signature component")
hybrid("downgrade", "signature", ["ML-DSA-65", "unknown-algorithm"], REVIEW, "ALGORITHM_UNKNOWN",
       "Hybrid contains an unknown component")

# Algorithms not named by the statement.
single("scope", "symmetric", "HMAC-SHA256", NOT_LISTED, "SYMMETRIC_NOT_NAMED")
single("scope", "symmetric", "AES-256-GCM", NOT_LISTED, "SYMMETRIC_NOT_NAMED")
single("scope", "signature", "RSA-PSS", REVIEW, "RSA_NOT_NAMED_REVIEW")
single("scope", "signature", -257, REVIEW, "RSA_NOT_NAMED_REVIEW")
single("scope", "key_exchange", "ECDH", REVIEW, "ALGORITHM_UNSPECIFIED")

# Unknown, conflicting and malformed metadata.
for alg in ("none", "", "ML-DSA", "ML-DSA-999", "Ed25519+ML-DSA-65", "ML-DSA-65-fake",
            "Dilithium3", "Ed25519\n", "ML\u2011DSA-65"):
    if alg == "":
        single("fail_closed", "signature", alg, REVIEW, M)
    else:
        single("fail_closed", "signature", alg, REVIEW, "ALGORITHM_UNKNOWN")
single("fail_closed", "signature", "ML-KEM-768", REVIEW, "PURPOSE_MISMATCH")
single("fail_closed", "key_exchange", "ML-DSA-65", REVIEW, "PURPOSE_MISMATCH")
single("fail_closed", "signature", "X25519", REVIEW, "PURPOSE_MISMATCH")
single("fail_closed", "signature", "HMAC-SHA256", REVIEW, "ALGORITHM_UNKNOWN")
single("fail_closed", "signature", True, REVIEW, M)
single("fail_closed", "signature", None, REVIEW, M)

for description, p in [
    ("Missing algorithm", {"purpose": "signature"}),
    ("Missing purpose", {"algorithm": "ML-DSA-65"}),
    ("Unknown purpose", {"purpose": "other", "algorithm": "ML-DSA-65"}),
    ("Both algorithm and hybrid are declared",
     {"purpose": "signature", "algorithm": "ML-DSA-65",
      "hybrid": {"components": ["Ed25519", "ML-DSA-65"], "require_all": True}}),
    ("Unknown field could hide a fallback",
     {"purpose": "signature", "algorithm": "ML-DSA-65", "fallback": ["Ed25519"]}),
    ("Hybrid with one component",
     {"purpose": "signature", "hybrid": {"components": ["ML-DSA-65"], "require_all": True}}),
    ("Hybrid with duplicate aliases",
     {"purpose": "signature", "hybrid": {"components": ["ML-DSA-65", "ml_dsa_65"], "require_all": True}}),
    ("Hybrid without require_all",
     {"purpose": "signature", "hybrid": {"components": ["Ed25519", "ML-DSA-65"]}}),
    ("Hybrid require_all is a string",
     {"purpose": "signature", "hybrid": {"components": ["Ed25519", "ML-DSA-65"], "require_all": "true"}}),
    ("Context flag is not a boolean",
     {"purpose": "signature", "algorithm": "Ed25519", "context": {"trust": "yes"}}),
    ("Accepted algorithms is not a list",
     {"purpose": "signature", "algorithm": "ML-DSA-65", "accepted_algorithms": "Ed25519"}),
]:
    case("fail_closed", description, p, REVIEW, M)

for field in ("trust", "internet_facing", "long_term"):
    case("priority", "Ed25519 path marked " + field,
         {"purpose": "signature", "algorithm": "Ed25519",
          "context": {field: True}}, NOT_READY, L, priority="HIGH")
case("priority", "DSA is immediate even for an internal path",
     {"purpose": "signature", "algorithm": "DSA", "context": {"trust": False}},
     NOT_READY, I, priority="IMMEDIATE")


def add_nist_cases():
    if any(c['group']=='nist_transition' for c in cases):
        return
    extra = [
        ("Ed25519 on 2027-12-31 is still deprecated",
         {"purpose": "signature", "algorithm": "Ed25519", "as_of": "2027-12-31"},
         NOT_READY, L),
        ("Ed25519 on 2028-01-01 is disallowed",
         {"purpose": "signature", "algorithm": "Ed25519", "as_of": "2028-01-01"},
         NOT_READY, L),
        ("Ed25519 legacy verification on 2028-01-01",
         {"purpose": "signature", "algorithm": "Ed25519", "as_of": "2028-01-01",
          "legacy_verification": True},
         NOT_READY, L),
        ("P-256 key exchange on 2028-01-01 is disallowed",
         {"purpose": "key_exchange", "algorithm": "ECDH P-256", "as_of": "2028-01-01"},
         NOT_READY, L),
        ("RSA on 2028-12-31 is not yet deprecated",
         {"purpose": "signature", "algorithm": "RSA", "as_of": "2028-12-31"},
         REVIEW, "RSA_NOT_NAMED_REVIEW"),
        ("RSA on 2029-01-01 is deprecated",
         {"purpose": "signature", "algorithm": "RSA", "as_of": "2029-01-01"},
         REVIEW, "RSA_NOT_NAMED_REVIEW"),
        ("RSA on 2033-01-01 is planned to be disallowed",
         {"purpose": "signature", "algorithm": "RSA", "as_of": "2033-01-01"},
         REVIEW, "RSA_NOT_NAMED_REVIEW"),
        ("P-384 on 2029-01-01 is deprecated",
         {"purpose": "signature", "algorithm": "P-384", "as_of": "2029-01-01"},
         INTERIM, T),
        ("P-521 on 2033-01-01 is planned to be disallowed",
         {"purpose": "key_exchange", "algorithm": "ECDH P-521", "as_of": "2033-01-01"},
         INTERIM, T),
        ("Invalid as_of date",
         {"purpose": "signature", "algorithm": "Ed25519", "as_of": "2027-13-01"},
         REVIEW, M),
        ("legacy_verification is not a boolean",
         {"purpose": "signature", "algorithm": "Ed25519", "legacy_verification": "yes"},
         REVIEW, M),
    ]
    for description, path, status, reason in extra:
        case("nist_transition", description, path, status, reason)


def encoded():
    import sys
    sys.path.insert(0, HERE)
    import pqc_check
    add_nist_cases()
    for item in cases:
        item["expected"] = pqc_check.check_path(item["path"])
    doc = {
        "profile": "pqc-readiness/1",
        "source": "ODNI, ONCD, NSA, CISA and NIST, USG Follow-Up Joint Statement on Post-Quantum Cryptography, 2026-12-30; NIST Cryptographic Algorithm Transitions, updated 2026-12-30",
        "cases": cases,
    }
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def write_sums():
    names = ["README.md", "build_vectors.py", "pqc_check.py",
             "pqc_readiness_vectors.json", "run_vectors.py"]
    lines = []
    for name in names:
        with open(os.path.join(HERE, name), "rb") as f:
            lines.append("%s  %s\n" % (hashlib.sha256(f.read()).hexdigest(), name))
    with open(os.path.join(HERE, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)


if __name__ == "__main__":
    with open(OUT, "wb") as f:
        f.write(encoded())
    if sys.argv[1:] == ["--write-sums"]:
        write_sums()
