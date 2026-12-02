"""Public smoke tests for CBOR web tokens."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from cwtclaims import (
    Tagged,
    check_claims,
    check_header,
    decode_cbor,
    encode_cbor,
    parse_cwt,
    validate,
    verify_mac,
)

NOW = 1_700_000_000
KEY = b"mac-key-7"


def claims(overrides=None, **extra):
    value = {
        1: "coap://as.example.test",
        2: "sensor-7",
        3: "light-1",
        4: NOW + 600,
        6: NOW - 100,
        7: b"\x01" * 8,
    }
    if overrides:
        value.update(overrides)
    value.update(extra)
    return value


def policy(overrides=None, **extra):
    value = {
        "algs": [5],
        "issuer": "coap://as.example.test",
        "audience": "light-1",
        "now": NOW,
        "leeway": 0,
    }
    if overrides:
        value.update(overrides)
    value.update(extra)
    return value


def build(claim_map=None, header=None, key=KEY, algorithm=5):
    claim_map = claims() if claim_map is None else claim_map
    head = {1: algorithm} if header is None else header
    protected = encode_cbor(head)
    payload = encode_cbor(claim_map)
    tag = hmac.new(key, encode_cbor(["MAC", protected, payload]), hashlib.sha256).digest()
    return encode_cbor(Tagged(61, [protected, {}, payload, tag]))


def test_cbor_is_definite_minimal_and_sorted():
    assert encode_cbor({3: b"x", 1: "a"}) == bytes.fromhex("a2016161034178")
    assert decode_cbor(encode_cbor({3: b"x", 1: "a"})) == {1: "a", 3: b"x"}
    assert encode_cbor(24) == b"\x18\x18"
    for bad in (b"\x7f\xff", b"\x18\x05", b"\x1c", b"\x01\x02", b"\xf9\x00\x00"):
        with pytest.raises(ValueError):
            decode_cbor(bad)


def test_token_needs_the_tag_and_a_four_element_structure():
    token = build()
    parsed = parse_cwt(token)
    assert parsed["claims"] == claims()
    assert parsed["header"] == {1: 5}
    protected = encode_cbor({1: 5})
    payload = encode_cbor(claims())
    bare = encode_cbor([protected, {}, payload, b"\x00" * 32])
    with pytest.raises(ValueError):
        parse_cwt(bare)
    with pytest.raises(ValueError):
        parse_cwt(encode_cbor(Tagged(61, [protected, {}, payload])))
    with pytest.raises(ValueError):
        parse_cwt(encode_cbor(Tagged(61, [protected, {1: 5}, payload, b"\x00" * 32])))


def test_header_labels_are_checked():
    assert check_header({1: 5}, policy())["ok"] is True
    assert check_header({1: -7}, policy())["reason"] == "alg"
    assert check_header({}, policy())["reason"] == "alg"
    assert check_header({1: 5, 2: [4]}, policy())["reason"] == "crit"
    assert check_header({1: 5, 2: []}, policy())["ok"] is True
    assert check_header({1: 5, 4: b"kid-1"}, policy())["ok"] is True
    assert check_header({1: 5, 4: b""}, policy())["reason"] == "kid"


def test_tag_covers_protected_header_and_payload():
    token = build()
    result = validate(token, policy(), KEY)
    assert result["ok"] is True
    assert result["alg"] == 5
    assert validate(build(key=b"other"), policy(), KEY)["reason"] == "mac"
    protected = encode_cbor({1: 5})
    payload = encode_cbor(claims())
    assert verify_mac(protected, payload, b"\x00" * 32, KEY, 5) is False
    assert verify_mac(protected, payload, hmac.new(
        KEY, encode_cbor(["MAC", protected, payload]), hashlib.sha256
    ).digest(), KEY, 5) is True


def test_registered_claims_are_bounded():
    pol = policy()
    assert check_claims(claims(), pol)["ok"] is True
    assert check_claims(claims({3: ["x", "light-1"]}), pol)["ok"] is True
    assert check_claims(claims({3: "light-2"}), pol)["reason"] == "aud"
    assert check_claims(claims({4: NOW}), pol)["reason"] == "exp"
    assert check_claims(claims({5: NOW + 1}), pol)["reason"] == "nbf"
    assert check_claims(claims({7: b"\x00" * 7}), pol)["reason"] == "cti"
    assert check_claims(claims({7: b"\x00" * 8}), pol)["ok"] is True
    assert check_claims({1: "coap://as.example.test"}, pol)["reason"] == "sub"