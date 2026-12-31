#!/usr/bin/env python3
"""Classify declared signature and key-establishment algorithms for PQC readiness.

Metadata only. Standard library only. No network, no keys, no cryptographic
operations. A result describes the declared algorithm identifier; it does not
verify a signature, a key exchange, or a deployed configuration.

    python3 -I -S vectors/pqc-readiness/pqc_check.py inventory.json

Input: {"paths": [{"id": "...", "purpose": "signature" | "key_exchange",
                   "algorithm": "Ed25519", ...}, ...]}

Hybrid declarations use:
    {"purpose": "signature", "hybrid": {
        "components": ["Ed25519", "ML-DSA-65"], "require_all": true}}

Optional fields:
  accepted_algorithms  Other standalone algorithms the same verifier still
                       accepts. Each one is also evaluated.
  context              trust, internet_facing, long_term (booleans), used only
                       to report a priority.

Exit code: 0 when every path is PQC_READY, INTERIM_OK or NOT_LISTED;
1 when any path is PQC_NOT_READY or REVIEW_REQUIRED; 2 for unreadable input.

Policy sources:
  ODNI, ONCD, NSA, CISA and NIST,
  "USG Follow-Up Joint Statement on Post-Quantum Cryptography", 2026-12-30.
  NIST, "Cryptographic Algorithm Transitions", updated 2026-12-30,
  https://csrc.nist.gov/projects/crypto-transitions
  That page supersedes the transition guidelines in SP 800-131A and NIST IR 8547.

Optional path field:
  as_of                 Evaluation date, YYYY-MM-DD. Defaults to 2027-01-01 so
                        published vectors stay stable. Pass the date you mean.
  legacy_verification   True only when the path solely verifies signatures or
                        recomputes keys for information already protected.
"""

import datetime
import json
import re
import sys

# category: (status, reason)
IMMEDIATE = ("PQC_NOT_READY", "STATEMENT_MITIGATE_IMMEDIATELY")
LISTED = ("PQC_NOT_READY", "STATEMENT_ACCELERATED_MIGRATION")
EDDSA_GENERIC = ("REVIEW_REQUIRED", "ALGORITHM_UNSPECIFIED")
INTERIM = ("INTERIM_OK", "INTERIM_P384_P521")
PQC = ("PQC_READY", "NIST_PQC_STANDARD")
UNKNOWN = ("REVIEW_REQUIRED", "ALGORITHM_UNKNOWN")
INVALID = ("REVIEW_REQUIRED", "METADATA_INVALID")
MISMATCH = ("REVIEW_REQUIRED", "PURPOSE_MISMATCH")

SIG = "signature"
KEX = "key_exchange"

# alias text -> (purposes, classification)
ALG = {}


def normalize(value):
    """Ignore ASCII case and the separators '-', '_' and space. Keep everything else."""
    if not value.isascii():
        return None
    return re.sub(r"[-_ ]", "", value.lower())


def add(purposes, classification, *names):
    for name in names:
        key = ("int", name) if type(name) is int else ("str", normalize(name))
        if key in ALG and ALG[key] != (frozenset(purposes), classification):
            raise ValueError("conflicting alias: %r" % (name,))
        ALG[key] = (frozenset(purposes), classification)


add([SIG], IMMEDIATE,
    "DSA", "ssh-dss", "DSA-SHA1", "DSA-SHA224", "DSA-SHA256",
    "DSA-1024", "DSA-2048", "DSA-3072")

add([KEX], IMMEDIATE,
    "IKE-group-22", "IKE-group-23", "IKE-group-24",
    "DH-group-22", "DH-group-23", "DH-group-24",
    "DH22", "DH23", "DH24", "group22", "group23", "group24")

add([SIG], IMMEDIATE,
    "BLS", "BLS12-381", "BLS-BLS12-381", "BLS12381G1", "BLS12381G2",
    "BLS-BN254", "BLS12-381-SHA-256-SSWU-RO", "BN254", "BN256", "BLS24-315",
    "pairing-based", "elliptic-curve-pairing")

add([KEX], IMMEDIATE,
    "pairing-based-key-exchange")

# The same pairing primitive can be used for signatures or key establishment.
add([SIG, KEX], IMMEDIATE, "pairing")

prime_curves = [
    "P-192", "P-224", "P-256",
    "secp112r1", "secp128r1", "secp160r1", "secp192r1", "secp224r1",
    "secp256r1", "prime192v1", "prime256v1", "nistp192", "nistp224", "nistp256",
    "secp160k1", "secp192k1", "secp224k1", "secp256k1",
    "brainpoolP160r1", "brainpoolP192r1", "brainpoolP224r1",
    "brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1",
    "brainpoolP256t1", "brainpoolP384t1", "brainpoolP512t1",
    "curve25519", "curve448",
]
for c in prime_curves:
    add([SIG, KEX], LISTED, c)
    add([SIG], LISTED, "ECDSA-" + c, "ECDSA " + c + " SHA-256")
    add([KEX], LISTED, "ECDH-" + c, "ECDHE-" + c, "EC DH " + c)

add([SIG], LISTED,
    "Ed25519", "Ed25519ctx", "Ed25519ph", "Ed448", "Ed448ph",
    "ssh-ed25519", "ssh-ed448", "sk-ssh-ed25519@openssh.com",
    "ECDSA-SHA2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ECDSA-SHA2-nistp224", "ecdsa-with-SHA256", "ecdsa-with-SHA224",
    "ES256", "ESP256", "ES256K", "ES256-P256",
    "ECDSA-P256-SHA256")
add([KEX], LISTED,
    "X25519", "X448", "ECDH-ES-P-256", "P-256-ECDH",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp224")

add([SIG, KEX], INTERIM,
    "P-384", "P-521", "secp384r1", "secp521r1", "nistp384", "nistp521")
add([SIG], INTERIM,
    "ECDSA-P-384", "ECDSA-P-521", "ECDSA P-384 SHA-384", "ECDSA P-521 SHA-512",
    "ECDSA-P-384-SHA-384", "ECDSA-P-521-SHA-512",
    "ECDSA-SHA2-nistp384", "ECDSA-SHA2-nistp521", "ES384", "ES512", "ESP384", "ESP521")
add([KEX], INTERIM,
    "ECDH-P-384", "ECDH-P-521", "ECDHE-P-384", "ECDHE-P-521",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521")

add([SIG], PQC, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLH_SETS = [a + str(b) + c for a in ("SHA2-", "SHAKE-") for b in (128, 192, 256) for c in ("s", "f")]
add([SIG], PQC, *["SLH-DSA-" + x for x in SLH_SETS])
add([KEX], PQC, "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")

add([SIG], LISTED, "EdDSA")

# COSE algorithm identifiers. Numeric values are interpreted only as COSE.
add([SIG], LISTED, -7, -47, -8, -19, -53)  # ES256, ES256K, EdDSA, Ed25519, Ed448
add([SIG], INTERIM, -35, -36, -51, -52)    # ES384, ES512, ESP384, ESP512
add([SIG], PQC, -48, -49, -50)           # ML-DSA-44, ML-DSA-65, ML-DSA-87
RSA = ("REVIEW_REQUIRED", "RSA_NOT_NAMED_REVIEW")
add([SIG], RSA, "RSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "RSA-PSS", "RSA-PKCS1-v1_5", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512", -257)
add([KEX], RSA, "RSA-OAEP", "RSA-KEM")
add([SIG, KEX], ("REVIEW_REQUIRED", "ALGORITHM_UNSPECIFIED"), "ECDSA", "ECDH", "ECDHE", "ECC", "EC")
add([KEX], ("REVIEW_REQUIRED", "ALGORITHM_UNSPECIFIED"), "DH", "DHE", "FFDHE", "diffie-hellman")

NOT_LISTED = ("NOT_LISTED", "SYMMETRIC_NOT_NAMED")

SEVERITY = {
    "PQC_READY": 0,
    "NOT_LISTED": 0,
    "INTERIM_OK": 1,
    "REVIEW_REQUIRED": 2,
    "PQC_NOT_READY": 3,
}

PATH_FIELDS = {"id", "purpose", "algorithm", "hybrid", "accepted_algorithms", "context",
               "as_of", "legacy_verification"}
DEFAULT_AS_OF = datetime.date(2027, 1, 1)
NIST_SOURCE = "NIST Cryptographic Algorithm Transitions, updated 2026-12-30"
CONTEXT_FIELDS = {"trust", "internet_facing", "long_term"}



FAMILY = {}

def tag(family, *names):
    for name in names:
        key = ("int", name) if type(name) is int else ("str", normalize(name))
        FAMILY[key] = family

tag("small_ecc",
    "P-192", "P-224", "P-256",
    "secp112r1", "secp128r1", "secp160r1", "secp192r1", "secp224r1", "secp256r1",
    "prime192v1", "prime256v1", "nistp192", "nistp224", "nistp256",
    "secp160k1", "secp192k1", "secp224k1", "secp256k1",
    "brainpoolP160r1", "brainpoolP192r1", "brainpoolP224r1",
    "brainpoolP256r1", "brainpoolP320r1", "brainpoolP256t1",
    "curve25519", "Ed25519", "Ed25519ctx", "Ed25519ph", "EdDSA",
    "ssh-ed25519", "sk-ssh-ed25519@openssh.com",
    "X25519", "ECDH P-256", "ECDSA P-256", "ES256", "ESP256", "ES256K",
    "ECDSA-SHA2-nistp256", "ecdsa-with-SHA256",
    -7, -9, -8, -19, -47)
# Generated aliases for the small prime curves.
for c in prime_curves:
    n = normalize(c)
    if n in {normalize(x) for x in (
        "brainpoolP384r1", "brainpoolP512r1", "brainpoolP384t1", "brainpoolP512t1",
        "curve448")}:
        continue
    for name in (c, "ECDSA-" + c, "ECDSA " + c + " SHA-256",
                 "ECDH-" + c, "ECDHE-" + c, "EC DH " + c):
        tag("small_ecc", name)

tag("later_qv",
    "P-384", "P-521", "secp384r1", "secp521r1", "nistp384", "nistp521",
    "ECDSA-P-384", "ECDSA-P-521", "ES384", "ES512", "ESP384", "ESP521",
    "ECDH-P-384", "ECDH-P-521", "ECDHE-P-384", "ECDHE-P-521",
    "brainpoolP384r1", "brainpoolP512r1", "brainpoolP384t1", "brainpoolP512t1",
    "curve448", "Ed448", "Ed448ph", "X448", "ssh-ed448",
    "RSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "RSA-PSS", "RSA-PKCS1-v1_5", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512",
    "RSA-OAEP", "RSA-KEM", -35, -36, -51, -52, -53, -257)

tag("ffdh186",
    "IKE-group-22", "IKE-group-23", "IKE-group-24",
    "DH-group-22", "DH-group-23", "DH-group-24",
    "DH22", "DH23", "DH24", "group22", "group23", "group24",
    "FFDH", "MQV")

tag("dsa", "DSA", "ssh-dss", "DSA-SHA1", "DSA-SHA224", "DSA-SHA256",
    "DSA-1024", "DSA-2048", "DSA-3072")

tag("pairing",
    "BLS", "BLS12-381", "BLS-BLS12-381", "BLS12381G1", "BLS12381G2",
    "BLS-BN254", "BN254", "BN256", "BLS24-315",
    "pairing-based", "elliptic-curve-pairing", "pairing",
    "pairing-based-key-exchange")

tag("pqc", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", -48, -49, -50,
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
for family in ("SHA2", "SHAKE"):
    for bits in (128, 192, 256):
        for speed in ("s", "f"):
            tag("pqc", "SLH-DSA-%s-%d%s" % (family, bits, speed))



def _retag_missing():
    large = ("384", "521", "448", "512")
    for key in list(ALG):
        if key in FAMILY or key[0] != "str":
            continue
        name = key[1]
        if name in ("ecdsa", "ecdh", "ecdhe", "ecc", "ec", "dh", "dhe", "ffdhe", "diffiehellman"):
            continue
        if name == "ecdsawithsha224":
            FAMILY[key] = "small_ecc"
        elif name.startswith("bls") or "pairing" in name:
            FAMILY[key] = "pairing"
        elif "p384" in name or "p521" in name or "nistp384" in name or "nistp521" in name or "curve448" in name or "brainpoolp384" in name or "brainpoolp512" in name:
            FAMILY[key] = "later_qv"
        elif any(tok in name for tok in ("25519", "p256", "nistp256", "nistp224", "secp256", "es256")):
            FAMILY[key] = "small_ecc"

_retag_missing()


def family_of(algorithm):
    if type(algorithm) is int:
        return FAMILY.get(("int", algorithm))
    if type(algorithm) is str and algorithm and len(algorithm) <= 128:
        n = normalize(algorithm)
        if n is None:
            return None
        return FAMILY.get(("str", n))
    return None


def parse_as_of(value):
    if value is None:
        return DEFAULT_AS_OF
    if type(value) is not str or len(value) != 10:
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def nist_for_family(family, as_of, legacy):
    """Return NIST transition status for one algorithm family on as_of."""
    if family == "pqc":
        return {"status": "approved", "basis": "NIST_PQC_TARGET"}
    if family == "ffdh186":
        return {"status": "disallowed", "basis": "FFDH_MQV_FIPS186_DISALLOWED_NOW"}
    if family == "small_ecc":
        if as_of <= datetime.date(2027, 12, 31):
            return {"status": "deprecated", "basis": "ECC_BELOW_384_DEPRECATED_NOW",
                    "disallowed_after": "2027-12-31",
                    "legacy_exception_after": "2027-12-31"}
        if legacy:
            return {"status": "legacy_exception", "basis": "ECC_BELOW_384_LEGACY_VERIFICATION_ONLY",
                    "disallowed_after": "2027-12-31"}
        return {"status": "disallowed", "basis": "ECC_BELOW_384_DISALLOWED_AFTER_2027_12_31",
                "exception": "legacy verification and key recomputation for information already protected"}
    if family in ("dsa", "pairing"):
        return {"status": "review_required",
                "basis": "NOT_NAMED_ON_TRANSITIONS_PAGE",
                "planned_disallowed_after": "2032-12-31",
                "note": "The transitions page does not name this algorithm. The 2032 date is the planned general disallowance of quantum-vulnerable public-key algorithms."}
    if family == "later_qv":
        note = None
        if as_of <= datetime.date(2028, 12, 31):
            out = {"status": "approved", "basis": "QUANTUM_VULNERABLE_NOT_YET_DEPRECATED",
                   "deprecated_after": "2028-12-31",
                   "planned_disallowed_after": "2032-12-31"}
        elif as_of <= datetime.date(2032, 12, 31):
            out = {"status": "deprecated", "basis": "QUANTUM_VULNERABLE_DEPRECATED_AFTER_2028_12_31",
                   "planned_disallowed_after": "2032-12-31"}
        else:
            out = {"status": "planned_disallowed", "basis": "QUANTUM_VULNERABLE_PLANNED_DISALLOWED_AFTER_2032_12_31"}
        if note:
            out["note"] = note
        return out
    return {"status": "review_required", "basis": "NIST_STATUS_UNKNOWN"}


NIST_RANK = {
    "approved": 0,
    "not_applicable": 0,
    "legacy_exception": 1,
    "review_required": 2,
    "deprecated": 3,
    "planned_disallowed": 4,
    "disallowed": 5,
}


def collect_algorithms(path):
    found = []
    if "algorithm" in path:
        found.append(path["algorithm"])
    hybrid = path.get("hybrid")
    if type(hybrid) is dict and type(hybrid.get("components")) is list:
        found.extend(hybrid["components"])
    accepted = path.get("accepted_algorithms")
    if type(accepted) is list:
        found.extend(accepted)
    return found


def nist_transition(path, purpose):
    as_of = parse_as_of(path.get("as_of"))
    legacy = path.get("legacy_verification", False)
    if as_of is None or type(legacy) is not bool:
        return {"status": "review_required", "basis": "METADATA_INVALID",
                "source": NIST_SOURCE}
    if purpose == "symmetric":
        return {"status": "not_applicable", "basis": "SYMMETRIC_NOT_IN_PUBLIC_KEY_TRANSITION",
                "as_of": as_of.isoformat(), "source": NIST_SOURCE}
    parts = []
    for alg in collect_algorithms(path):
        fam = family_of(alg)
        item = nist_for_family(fam, as_of, legacy)
        item["algorithm"] = alg
        parts.append(item)
    if not parts:
        worst = {"status": "review_required", "basis": "NIST_STATUS_UNKNOWN"}
    else:
        worst = max(parts, key=lambda x: NIST_RANK.get(x["status"], 2))
    out = {k: v for k, v in worst.items() if k != "algorithm"}
    out["as_of"] = as_of.isoformat()
    out["source"] = NIST_SOURCE
    if len(parts) > 1:
        out["components"] = [{"algorithm": x.get("algorithm"), "status": x["status"]} for x in parts]
    return out


def lookup(algorithm, purpose):
    if type(algorithm) is int:
        key = ("int", algorithm)
    elif type(algorithm) is str and algorithm and len(algorithm) <= 128:
        n = normalize(algorithm)
        key = ("str", n) if n is not None else None
    else:
        return INVALID

    if purpose == "symmetric":
        if type(algorithm) is str:
            n = normalize(algorithm)
            known = {normalize(x) for x in (
                "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512", "HS256", "HS384", "HS512",
                "AES-128", "AES-192", "AES-256", "AES-128-GCM", "AES-256-GCM",
                "ChaCha20-Poly1305")}
            if n in known:
                return NOT_LISTED
        if key in ALG:
            return MISMATCH
        return UNKNOWN

    if key not in ALG:
        return UNKNOWN
    purposes, classification = ALG[key]
    if purpose == "key_exchange" and algorithm is not None:
        # Pairing primitives recorded under the signature entries also cover
        # other pairing-based uses.
        if type(algorithm) is str and normalize(algorithm) in {
                normalize(x) for x in ("BLS12-381", "BN254", "BN256", "pairing-based",
                                       "elliptic-curve-pairing")}:
            return classification
    if purpose not in purposes:
        return MISMATCH
    return classification


def merge(results):
    """Return the worst result. Immediate-mitigation reasons win within PQC_NOT_READY."""
    def rank(r):
        return (SEVERITY[r[0]], 1 if r[1] == IMMEDIATE[1] else 0)
    best = results[0]
    for r in results[1:]:
        if rank(r) > rank(best):
            best = r
    return best


def evaluate_hybrid(h, purpose):
    if type(h) is not dict or set(h) - {"components", "require_all"}:
        return INVALID
    comps = h.get("components")
    required = h.get("require_all")
    if type(comps) is not list or len(comps) < 2 or len(comps) > 8:
        return INVALID
    if type(required) is not bool or purpose not in (SIG, KEX):
        return INVALID
    keys = []
    for c in comps:
        if type(c) is str:
            keys.append(("str", normalize(c)))
        elif type(c) is int:
            keys.append(("int", c))
        else:
            return INVALID
    if len(set(keys)) != len(keys):
        return INVALID

    results = [lookup(c, purpose) for c in comps]
    for r in results:
        if r in (INVALID, MISMATCH, UNKNOWN, EDDSA_GENERIC):
            return r
    # DSA, deprecated DH groups and pairing-based cryptography must be
    # mitigated immediately. A hybrid containing one is not cleared here.
    if IMMEDIATE in results:
        return IMMEDIATE
    if not any(r == PQC for r in results):
        classical = [r for r in results if r[0] == "PQC_NOT_READY"]
        if classical:
            return merge(classical)
        return ("REVIEW_REQUIRED", "HYBRID_WITHOUT_PQC")
    if required is not True:
        return ("PQC_NOT_READY", "HYBRID_NOT_STRICT")
    return ("PQC_READY", "HYBRID_REQUIRES_ALL")


def result(classification, priority=None):
    status, reason = classification
    out = {"status": status, "reason": reason}
    if priority is not None:
        out["priority"] = priority
    return out


def priority_for(classification, context):
    status, reason = classification
    if status in ("PQC_READY", "NOT_LISTED"):
        return "NONE"
    if reason == IMMEDIATE[1]:
        return "IMMEDIATE"
    if context.get("trust") or context.get("internet_facing") or context.get("long_term"):
        return "HIGH" if status != "INTERIM_OK" else "PLAN"
    return "MEDIUM" if status != "INTERIM_OK" else "PLAN"


def check_path(path):
    out = _check_path(path)
    if type(path) is dict:
        purpose = path.get("purpose") if type(path.get("purpose")) is str else None
        out["nist_transition"] = nist_transition(path, purpose)
    else:
        out["nist_transition"] = {"status": "review_required", "basis": "METADATA_INVALID",
                                  "source": NIST_SOURCE}
    return out


def _check_path(path):
    if type(path) is not dict or set(path) - PATH_FIELDS:
        return result(INVALID)
    purpose = path.get("purpose")
    if type(purpose) is not str or purpose not in (SIG, KEX, "symmetric"):
        return result(INVALID)
    if ("algorithm" in path) == ("hybrid" in path):
        return result(INVALID)
    context = path.get("context", {})
    if (type(context) is not dict or set(context) - CONTEXT_FIELDS
            or any(type(v) is not bool for v in context.values())):
        return result(INVALID)
    if "as_of" in path and parse_as_of(path.get("as_of")) is None:
        return result(INVALID)
    if "legacy_verification" in path and type(path.get("legacy_verification")) is not bool:
        return result(INVALID)

    if "hybrid" in path:
        current = evaluate_hybrid(path["hybrid"], purpose)
    else:
        current = lookup(path["algorithm"], purpose)

    accepted = path.get("accepted_algorithms", [])
    if type(accepted) is not list or len(accepted) > 32:
        return result(INVALID)
    alternatives = [lookup(a, purpose) for a in accepted]
    combined = current
    for alt in alternatives:
        if merge([combined, alt]) == alt and alt != combined:
            if alt[0] == "PQC_NOT_READY" and alt[1] != IMMEDIATE[1]:
                combined = ("PQC_NOT_READY", "CLASSICAL_FALLBACK_ACCEPTED")
            else:
                combined = alt
        elif alt == IMMEDIATE:
            combined = IMMEDIATE
    if current == INVALID or combined == INVALID:
        return result(INVALID)
    return result(combined, priority_for(combined, context))


def load_json(fileobj):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key: " + k)
            out[k] = v
        return out

    def constant(name):
        raise ValueError("invalid JSON constant: " + name)

    return json.load(fileobj, object_pairs_hook=pairs, parse_constant=constant)


def main(argv):
    if len(argv) != 1:
        print("usage: pqc_check.py inventory.json", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as f:
            doc = load_json(f)
        if type(doc) is not dict or set(doc) != {"paths"} or type(doc["paths"]) is not list or not doc["paths"]:
            raise ValueError("expected a non-empty 'paths' list")
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    rows = []
    for i, p in enumerate(doc["paths"]):
        r = check_path(p)
        row = {"id": p.get("id", i) if type(p) is dict else i}
        row.update(r)
        rows.append(row)
    print(json.dumps({"results": rows}, indent=2, sort_keys=True))
    flagged = any(r["status"] in ("PQC_NOT_READY", "REVIEW_REQUIRED") for r in rows)
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
