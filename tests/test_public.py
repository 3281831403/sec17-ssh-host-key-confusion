"""Public smoke tests for the SSH host key guard."""

from __future__ import annotations

import base64
import hashlib

import pytest

from sshhostkey import (
    ALGOS,
    STAGES,
    canon_host,
    family,
    fingerprint,
    matches,
    parse_known,
    profile,
    read_hello,
    run_hello,
)

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIExample"
OTHER = "AAAAC3NzaC1lZDI1NTE5AAAAIDifferent"
HOST = "git.internal"


def entry(host=HOST, port=22, algo="ssh-ed25519", key=KEY):
    return {"host": host, "port": port, "algo": algo, "key": key}


def doc(entries=None, allow_sha1=False, accept_new=False):
    return {
        "policy": {"allow_sha1": allow_sha1, "accept_new": accept_new},
        "entries": list([entry()] if entries is None else entries),
    }


def hello(host=HOST, port=22, algo="ssh-ed25519", key=KEY, sig_algo="ssh-ed25519"):
    return {"host": host, "port": port, "algo": algo, "key": key, "sig_algo": sig_algo}


def hashed(host=HOST, salt=b"abcdefgh"):
    digest = base64.b64encode(hashlib.sha1(salt + host.encode()).digest()).decode()
    return "|1|" + base64.b64encode(salt).decode() + "|" + digest


def test_known_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["algos"] == list(ALGOS)
    assert prof["max_keys"] == 3 and prof["max_host"] == 64
    state = parse_known(doc())
    assert state["entries"][0]["host"] == HOST
    assert state["entries"][0]["kind"] == "plain"
    assert state["allow_sha1"] is False and state["accept_new"] is False
    assert parse_known(doc(entries=[entry("*.corp.internal")]))["entries"][0]["kind"] == (
        "wildcard"
    )
    assert parse_known(doc(entries=[entry(hashed())]))["entries"][0]["kind"] == "hashed"
    for broken in (
        doc(entries=[entry(algo="ssh-dss")]),
        doc(entries=[entry(port=0)]),
        doc(entries=[entry(port=65536)]),
        doc(entries=[entry(key="short")]),
        doc(entries=[entry(), entry()]),
        doc(entries=[entry(), entry("a.internal"), entry("b.internal"),
                     entry("c.internal")]),
        doc(entries=[entry(host="|1|abc|def")]),
        doc(entries=[entry(host="*.")]),
        dict(doc(), policy={"allow_sha1": 1, "accept_new": False}),
        dict(doc(), spare=1),
    ):
        with pytest.raises(ValueError):
            parse_known(broken)


def test_host_canonicalisation_and_hello_shape():
    assert canon_host("Git.Internal.") == HOST
    assert canon_host("a.b.c") == "a.b.c"
    with pytest.raises(ValueError):
        canon_host("-bad-")
    with pytest.raises(ValueError):
        canon_host("a..b")
    fields = read_hello(hello(host="Git.Internal."))
    assert fields["host"] == HOST and fields["port"] == 22
    assert fields["algo"] == "ssh-ed25519" and fields["sig_algo"] == "ssh-ed25519"
    for broken in (
        hello(host=""),
        hello(port=0),
        hello(algo="ssh-dss"),
        hello(sig_algo="sha1"),
        hello(key="short"),
        dict(hello(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_hello(broken)
    assert run_hello(doc(), hello(host="Git.Internal."))["state"] == "accepted"


def test_lookup_matches_keys_and_ports():
    state = parse_known(doc())
    assert matches(state["entries"][0], HOST, 22) is True
    assert matches(state["entries"][0], HOST, 2222) is False
    assert family("rsa-sha2-256") == family("ssh-rsa") == "rsa"
    assert fingerprint(KEY) == fingerprint(KEY)
    assert fingerprint(KEY) != fingerprint(OTHER)
    ok = run_hello(doc(), hello())
    assert ok["state"] == "accepted" and ok["action"] == "matched"
    changed = run_hello(doc(), hello(key=OTHER))
    assert changed["state"] == "dropped" and changed["stage"] == "lookup"
    assert changed["reason"] == "key_mismatch"
    moved = run_hello(doc(), hello(port=2222))
    assert moved["reason"] == "unknown_host"
    newbie = run_hello(doc(accept_new=True), hello(host="new.internal"))
    assert newbie["state"] == "accepted" and newbie["action"] == "learned"
    strict = run_hello(doc(), hello(host="new.internal"))
    assert strict["reason"] == "unknown_host"


def test_hash_and_wildcard_matching():
    state = parse_known(doc(entries=[entry(hashed())]))
    assert matches(state["entries"][0], HOST, 22) is True
    assert matches(state["entries"][0], "other.internal", 22) is False
    assert run_hello(doc(entries=[entry(hashed())]), hello())["state"] == "accepted"
    wild = parse_known(doc(entries=[entry("*.corp.internal")]))
    assert matches(wild["entries"][0], "a.corp.internal", 22) is True
    assert matches(wild["entries"][0], "a.b.corp.internal", 22) is False
    assert matches(wild["entries"][0], "corp.internal", 22) is False
    assert run_hello(doc(entries=[entry("*.corp.internal")]),
                     hello(host="a.corp.internal"))["state"] == "accepted"
    deep = run_hello(doc(entries=[entry("*.corp.internal")]),
                     hello(host="a.b.corp.internal"))
    assert deep["reason"] == "unknown_host"


def test_signature_family_and_sha1_policy():
    rsa = "AAAAC3NzaC1yc2EAAAADAQABExample"
    document = doc(entries=[entry(algo="ssh-rsa", key=rsa)])
    good = run_hello(document, hello(algo="ssh-rsa", key=rsa, sig_algo="rsa-sha2-256"))
    assert good["state"] == "accepted" and good["family"] == "rsa"
    assert good["sha1"] is False and good["port"] == 22
    assert good["stages"] == list(STAGES) and good["fingerprint"] == fingerprint(rsa)
    weak = run_hello(document, hello(algo="ssh-rsa", key=rsa, sig_algo="ssh-rsa"))
    assert weak["state"] == "dropped" and weak["stage"] == "signature"
    assert weak["reason"] == "sha1_forbidden"
    allowed = run_hello(doc(entries=[entry(algo="ssh-rsa", key=rsa)], allow_sha1=True),
                        hello(algo="ssh-rsa", key=rsa, sig_algo="ssh-rsa"))
    assert allowed["state"] == "accepted" and allowed["sha1"] is True
    crossed = run_hello(document, hello(algo="ssh-rsa", key=rsa, sig_algo="ssh-ed25519"))
    assert crossed["reason"] == "algo_confusion"
    for key in ("host", "algo", "family", "fingerprint", "action"):
        assert weak[key] == ""
    assert weak["port"] == 0 and weak["sha1"] is False
