"""Offline anchor and witness check for an external append-only log. Stdlib only.

The log is a local fake transparency log in the RFC 6962 and RFC 9162 style.
Each leaf is SHA-256(0x00 || entry). Each interior node is
SHA-256(0x01 || left || right). The tree head is signed with Ed25519.

The conforming check accepts an anchor only when all of these hold.

1. The witness is a log entry. A statement from a second device under the
   same administrator is not an independent copy.
2. The signed tree head verifies under the pinned log public key.
3. The inclusion proof places the entry under that signed tree head.
4. The head recorded in the entry equals the local ledger head.
5. The newest accepted log index never decreases.
6. Freshness is measured from the entry's integrated time in the log to the
   timestamp of the signed tree head. The host clock is not read.

Any missing, malformed, or failing input is rejected with a reason code.
"""
import hashlib
import json


# ---------------------------------------------------------------- Ed25519
# Pure Python Ed25519 verification and signing, following RFC 8032.
# Test keys only. This is not constant time and is not for production keys.

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _recover_x(y, sign):
    if y >= _P:
        return None
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _recover_x(_BY, 0)
_B = (_BX, _BY, 1, _BX * _BY % _P)
_NEUTRAL = (0, 1, 1, 0)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    q = _NEUTRAL
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _equal(p, q):
    x1, y1, z1, _t1 = p
    x2, y2, z2, _t2 = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _compress(p):
    x, y, z, _t = p
    zi = pow(z, _P - 2, _P)
    x, y = x * zi % _P, y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _expand(seed):
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(seed):
    a, _prefix = _expand(seed)
    return _compress(_mul(a, _B))


def ed25519_sign(seed, message):
    a, prefix = _expand(seed)
    pub = _compress(_mul(a, _B))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    big_r = _compress(_mul(r, _B))
    k = int.from_bytes(_sha512(big_r + pub + message), "little") % _L
    s = (r + k * a) % _L
    return big_r + s.to_bytes(32, "little")


def ed25519_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    a_point = _decompress(public)
    r_point = _decompress(signature[:32])
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _L
    return _equal(_mul(s, _B), _add(r_point, _mul(k, a_point)))


# ------------------------------------------------------------ Merkle tree

def leaf_hash(entry_bytes):
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves):
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_path(leaves, index):
    n = len(leaves)
    if n <= 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_path(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def root_from_inclusion(leaf, index, tree_size, path):
    """RFC 9162 section 2.1.3.2. Returns the root or None."""
    if index >= tree_size or index < 0:
        return None
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


# ------------------------------------------------------------- encodings

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def entry_bytes(entry):
    return canonical(entry)


def sth_bytes(sth):
    body = {k: sth[k] for k in ("log_id", "tree_size", "root_hash", "timestamp")}
    return b"nimadflow-test-log-sth-v1\n" + canonical(body)


def _hex(value, length=64):
    return (type(value) is str and len(value) == length
            and all(c in "0123456789abcdef" for c in value))


def _int(value):
    return type(value) is int and value >= 0


# --------------------------------------------------------------- results

def _reject(reason):
    return {"verdict": "reject", "reason": reason}


def _accept():
    return {"verdict": "accept", "reason": None}


SAME_ADMIN_KINDS = ("same_admin_device", "local_witness_file")


def verify_anchor(policy, state, evidence):
    """Conforming fail-closed check. Returns {verdict, reason}."""
    try:
        return _verify(policy, state, evidence)
    except Exception:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")


def _verify(policy, state, evidence):
    if type(policy) is not dict or type(state) is not dict or type(evidence) is not dict:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    pinned = policy.get("pinned_log_public_key")
    window = policy.get("freshness_window_seconds")
    local_head = state.get("local_ledger_head")
    last_index = state.get("last_accepted_log_index")
    if not _hex(pinned) or not _int(window) or not _hex(local_head):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    if last_index is not None and not _int(last_index):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")

    witness = evidence.get("witness")
    if type(witness) is not dict:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    kind = witness.get("kind")
    if kind in SAME_ADMIN_KINDS:
        return _reject("WITNESS_NOT_INDEPENDENT")
    if kind != "transparency_log":
        return _reject("ANCHOR_EVIDENCE_MALFORMED")

    sth = witness.get("signed_tree_head")
    entry = witness.get("entry")
    proof = witness.get("inclusion_proof")
    index = witness.get("log_index")
    if type(sth) is not dict or type(entry) is not dict or type(proof) is not list:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    if not _int(index) or not _int(sth.get("tree_size")) or not _int(sth.get("timestamp")):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    if not _hex(sth.get("root_hash")) or type(sth.get("log_id")) is not str:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    if not all(_hex(p) for p in proof):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    try:
        signature = bytes.fromhex(sth.get("signature", ""))
    except (TypeError, ValueError):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")

    # 2. The tree head must be signed by the pinned log key.
    if sth.get("log_public_key") != pinned:
        return _reject("LOG_KEY_NOT_PINNED")
    if not ed25519_verify(bytes.fromhex(pinned), sth_bytes(sth), signature):
        return _reject("STH_SIGNATURE_INVALID")

    # 3. The inclusion proof must place this entry under that tree head.
    root = root_from_inclusion(
        leaf_hash(entry_bytes(entry)), index, sth["tree_size"],
        [bytes.fromhex(p) for p in proof],
    )
    if root is None or root.hex() != sth["root_hash"]:
        return _reject("INCLUSION_PROOF_INVALID")
    if entry.get("log_index") != index:
        return _reject("INCLUSION_PROOF_INVALID")
    integrated = entry.get("integrated_time")
    if not _int(integrated):
        return _reject("ANCHOR_EVIDENCE_MALFORMED")

    # 4. The anchored head must equal the local ledger head.
    if entry.get("ledger_head") != local_head:
        return _reject("WITNESS_HEAD_MISMATCH")

    # 5. The newest accepted log index never decreases.
    if last_index is not None and index < last_index:
        return _reject("ANCHOR_INDEX_REPLAY")

    # 6. Freshness from the log's own times. The host clock is not read.
    age = sth["timestamp"] - integrated
    if age < 0:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
    if age > window:
        host_clock = evidence.get("host_clock")
        if _int(host_clock) and host_clock < integrated:
            return _reject("ANCHOR_STALE_HOST_CLOCK_ROLLBACK")
        return _reject("ANCHOR_STALE")
    return _accept()


def naive_verify(policy, state, evidence):
    """Deliberately weak comparison model, used only as a negative control.

    It trusts the key that the evidence names instead of a pinned key, it
    accepts a witness from a second device under the same administrator, it
    measures freshness with the host clock, and it does not check that the
    log index moves forward.
    """
    try:
        witness = evidence.get("witness")
        window = policy["freshness_window_seconds"]
        host_clock = evidence["host_clock"]
        if witness.get("kind") in SAME_ADMIN_KINDS:
            if witness.get("ledger_head") != state["local_ledger_head"]:
                return _reject("WITNESS_HEAD_MISMATCH")
            if host_clock - witness["recorded_time"] > window:
                return _reject("ANCHOR_STALE")
            return _accept()
        sth = witness["signed_tree_head"]
        entry = witness["entry"]
        key = bytes.fromhex(sth["log_public_key"])
        if not ed25519_verify(key, sth_bytes(sth), bytes.fromhex(sth["signature"])):
            return _reject("STH_SIGNATURE_INVALID")
        root = root_from_inclusion(
            leaf_hash(entry_bytes(entry)), witness["log_index"], sth["tree_size"],
            [bytes.fromhex(p) for p in witness["inclusion_proof"]],
        )
        if root is None or root.hex() != sth["root_hash"]:
            return _reject("INCLUSION_PROOF_INVALID")
        if entry.get("ledger_head") != state["local_ledger_head"]:
            return _reject("WITNESS_HEAD_MISMATCH")
        if host_clock - entry["integrated_time"] > window:
            return _reject("ANCHOR_STALE")
        return _accept()
    except Exception:
        return _reject("ANCHOR_EVIDENCE_MALFORMED")
