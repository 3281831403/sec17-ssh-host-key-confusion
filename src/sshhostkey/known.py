"""SSH host key and known_hosts verification guard."""

from __future__ import annotations

import base64
import binascii
import hashlib

ERROR = "invalid ssh guard request"
STAGES = ("document", "hello", "lookup", "signature", "emit")
ALGOS = (
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
)
FAMILY = {
    "ssh-rsa": "rsa",
    "rsa-sha2-256": "rsa",
    "rsa-sha2-512": "rsa",
    "ssh-ed25519": "ed25519",
    "ecdsa-sha2-nistp256": "ecdsa",
}
B64 = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=")
LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
MAX_KEYS = 3
MAX_HOST = 64


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _key(value):
    text = _text(value, 16, 64)
    if any(char not in B64 for char in text):
        _fail()
    return text


def _algo(value):
    if not isinstance(value, str) or value not in ALGOS:
        _fail()
    return value


def _label(value):
    if not 1 <= len(value) <= 63:
        _fail()
    if value[0] == "-" or value[-1] == "-":
        _fail()
    if any(char not in LDH for char in value):
        _fail()
    return value


def canon_host(value):
    """Return the canonical form of one host name."""
    if not isinstance(value, str) or not value.isascii():
        _fail()
    text = value.lower()
    if text.endswith("."):
        text = text[:-1]
    if not 1 <= len(text) <= MAX_HOST:
        _fail()
    for label in text.split("."):
        _label(label)
    return text


def _b64(value, low, high):
    text = _text(value, low, high)
    if any(char not in B64 for char in text):
        _fail()
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        _fail()


def _hashed(value):
    parts = value.split("|")
    if len(parts) != 4 or parts[0] != "" or parts[1] != "1":
        _fail()
    salt = _b64(parts[2], 4, 24)
    digest = _b64(parts[3], 12, 32)
    if len(digest) != 20:
        _fail()
    return salt, digest


def profile():
    """Report the vocabulary, the stage order and the table budgets."""
    return {
        "stages": list(STAGES),
        "algos": list(ALGOS),
        "families": sorted(set(FAMILY.values())),
        "max_keys": MAX_KEYS,
        "max_host": MAX_HOST,
    }


def parse_known(document):
    """Validate one known_hosts document and freeze its entries."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"policy", "entries"}:
        _fail()
    policy = document["policy"]
    if not isinstance(policy, dict) or set(policy) != {
        "allow_sha1",
        "accept_new",
    }:
        _fail()
    for key in ("allow_sha1", "accept_new"):
        if not isinstance(policy[key], bool):
            _fail()
    entries = document["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_KEYS:
        _fail()
    frozen = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"host", "port", "algo", "key"}:
            _fail()
        raw = _text(entry["host"], 1, 96)
        if raw.startswith("|1|"):
            _hashed(raw)
            host = raw
            kind = "hashed"
        elif raw.startswith("*."):
            host = "*." + canon_host(raw[2:])
            kind = "wildcard"
        else:
            host = canon_host(raw)
            kind = "plain"
        port = _count(entry["port"], 1, 65535)
        algo = _algo(entry["algo"])
        key = _key(entry["key"])
        marker = (host, port, algo)
        if marker in seen:
            _fail()
        seen.add(marker)
        frozen.append({"host": host, "port": port, "algo": algo, "key": key, "kind": kind})
    return {
        "allow_sha1": policy["allow_sha1"],
        "accept_new": policy["accept_new"],
        "entries": frozen,
    }


def read_hello(hello):
    """Validate one server host key offer and freeze its fields."""
    if not isinstance(hello, dict):
        _fail()
    if set(hello) != {"host", "port", "algo", "key", "sig_algo"}:
        _fail()
    host = canon_host(hello["host"])
    port = _count(hello["port"], 1, 65535)
    algo = _algo(hello["algo"])
    key = _key(hello["key"])
    sig_algo = _algo(hello["sig_algo"])
    return {"host": host, "port": port, "algo": algo, "key": key, "sig_algo": sig_algo}


def family(algo):
    """Report the cryptographic family of one algorithm name."""
    return FAMILY[_algo(algo)]


def fingerprint(key):
    """Return a short stable fingerprint of one host key blob."""
    text = _key(key)
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:16]


def matches(entry, host, port):
    """Report whether one known_hosts entry covers this host and port."""
    target = canon_host(host)
    number = _count(port, 1, 65535)
    if entry["port"] != number:
        return False
    if entry["kind"] == "plain":
        return entry["host"] == target
    if entry["kind"] == "wildcard":
        suffix = entry["host"][2:]
        if not target.endswith("." + suffix):
            return False
        rest = target[: -(len(suffix) + 1)]
        return "." not in rest
    salt, digest = _hashed(entry["host"])
    candidate = hashlib.sha1(salt + target.encode("ascii")).digest()
    return candidate == digest


def _lookup_reason(state, fields):
    family_wanted = FAMILY[fields["algo"]]
    covered = False
    for entry in state["entries"]:
        if not matches(entry, fields["host"], fields["port"]):
            continue
        covered = True
        if FAMILY[entry["algo"]] != family_wanted:
            continue
        if entry["key"] != fields["key"]:
            return "key_mismatch"
        return ""
    if covered:
        return "algo_confusion"
    return "unknown_host"


def _signature_reason(state, fields):
    if fields["sig_algo"] == "ssh-rsa" and not state["allow_sha1"]:
        return "sha1_forbidden"
    if FAMILY[fields["sig_algo"]] != FAMILY[fields["algo"]]:
        return "algo_confusion"
    return ""


def _dropped(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "action": "",
        "host": "",
        "port": 0,
        "algo": "",
        "family": "",
        "fingerprint": "",
        "sha1": False,
    }


def run_hello(document, hello):
    """Walk document, hello, lookup, signature and emit for one offer."""
    try:
        state = parse_known(document)
    except (ValueError, TypeError):
        return _dropped("document", "bad_document")
    try:
        fields = read_hello(hello)
    except (ValueError, TypeError):
        return _dropped("hello", "bad_hello")
    known = any(matches(entry, fields["host"], fields["port"]) for entry in state["entries"])
    reason = _lookup_reason(state, fields)
    if reason == "unknown_host" and state["accept_new"]:
        reason = ""
    if reason:
        return _dropped("lookup", reason)
    reason = _signature_reason(state, fields)
    if reason:
        return _dropped("signature", reason)
    return {
        "state": "accepted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "action": "matched" if known else "learned",
        "host": fields["host"],
        "port": fields["port"],
        "algo": fields["algo"],
        "family": FAMILY[fields["algo"]],
        "fingerprint": fingerprint(fields["key"]),
        "sha1": fields["sig_algo"] == "ssh-rsa",
    }
