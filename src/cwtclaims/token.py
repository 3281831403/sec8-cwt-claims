"""CBOR web tokens as carried by constrained devices.

A token is a tag 61 wrapper around a four element COSE_Mac0 structure: the
protected header bytes, the unprotected header map, the payload bytes that hold
the claim map, and the authentication tag.  Claim names are the integer labels
of the CWT registry.  Every length in the encoding is definite and minimal, and
map keys are ordered by their encoded bytes so that two encoders of the same
claim set produce identical bytes.
"""

from __future__ import annotations

import hashlib
import hmac

ISS = 1
SUB = 2
AUD = 3
EXP = 4
NBF = 5
IAT = 6
CTI = 7
ALG = 1
CRIT = 2
KID = 4
CWT_TAG = 61
DIGESTS = {5: hashlib.sha256, 6: hashlib.sha384, 7: hashlib.sha512}
CTI_LENGTH = 8


class Tagged:
    """A CBOR tag with its payload."""

    __slots__ = ("number", "value")

    def __init__(self, number, value):
        self.number = number
        self.value = value

    def __eq__(self, other):
        return (
            isinstance(other, Tagged)
            and self.number == other.number
            and self.value == other.value
        )

    def __repr__(self):
        return "Tagged(%r, %r)" % (self.number, self.value)


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value < 0x100000000:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")


def _length(info, data, offset):
    if info < 24:
        return info, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    size = sizes.get(info)
    if size is None:
        raise ValueError("reserved additional information")
    end = offset + size
    if end > len(data):
        raise ValueError("truncated head")
    value = int.from_bytes(data[offset:end], "big")
    floors = {1: 24, 2: 0x100, 4: 0x10000, 8: 0x100000000}
    if value < floors[size]:
        raise ValueError("length is not minimally encoded")
    return value, end


def _decode(data, offset):
    if offset >= len(data):
        raise ValueError("truncated value")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    info = initial & 0x1F
    if info == 31:
        raise ValueError("indefinite length is not allowed")
    length, offset = _length(info, data, offset)
    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2:
        end = offset + length
        if end > len(data):
            raise ValueError("truncated byte string")
        return bytes(data[offset:end]), end
    if major == 3:
        end = offset + length
        if end > len(data):
            raise ValueError("truncated text string")
        try:
            return data[offset:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise ValueError("text string is not utf-8") from exc
    if major == 4:
        items = []
        for _ in range(length):
            item, offset = _decode(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        pairs = {}
        previous = None
        for _ in range(length):
            start = offset
            key, offset = _decode(data, offset)
            encoded_key = data[start:offset]
            if previous is not None and encoded_key <= previous:
                raise ValueError("map keys are duplicated or out of order")
            previous = encoded_key
            value, offset = _decode(data, offset)
            try:
                pairs[key] = value
            except TypeError as exc:
                raise ValueError("map key is not a scalar") from exc
        return pairs, offset
    if major == 6:
        if length > 0xFFFFFFFF:
            raise ValueError("tag is out of range")
        inner, offset = _decode(data, offset)
        return Tagged(length, inner), offset
    raise ValueError("float and simple values are not allowed")


def decode_cbor(data):
    """Decode one definite, minimally encoded CBOR value."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("input must be bytes")
    value, offset = _decode(bytes(data), 0)
    if offset != len(data):
        raise ValueError("trailing bytes")
    return value


def encode_cbor(value):
    """Encode one value deterministically."""
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, Tagged):
        return _head(6, value.number) + encode_cbor(value.value)
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(encode_cbor(item) for item in value)
    if isinstance(value, dict):
        encoded = []
        for key, item in value.items():
            encoded.append((encode_cbor(key), encode_cbor(item)))
        encoded.sort(key=lambda pair: pair[0])
        return _head(5, len(encoded)) + b"".join(key + item for key, item in encoded)
    raise ValueError("value is not encodable: %r" % (type(value).__name__,))


def _bad(reason):
    return {"ok": False, "reason": reason}


def parse_cwt(token):
    """Unwrap the tag, the structure and the three header buckets."""
    if not isinstance(token, (bytes, bytearray)):
        raise ValueError("token must be bytes")
    outer = decode_cbor(token)
    if not isinstance(outer, Tagged) or outer.number != CWT_TAG:
        raise ValueError("token must be wrapped in tag 61")
    structure = outer.value
    if not isinstance(structure, list) or len(structure) != 4:
        raise ValueError("structure must hold four elements")
    protected_bytes, unprotected, payload, tag = structure
    if not isinstance(protected_bytes, (bytes, bytearray)):
        raise ValueError("protected header must be bytes")
    if not isinstance(unprotected, dict):
        raise ValueError("unprotected header must be a map")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("payload must be bytes")
    if not isinstance(tag, (bytes, bytearray)):
        raise ValueError("tag must be bytes")
    protected = decode_cbor(bytes(protected_bytes)) if protected_bytes else {}
    if not isinstance(protected, dict):
        raise ValueError("protected header must decode to a map")
    for label in protected:
        if label in unprotected:
            raise ValueError("header label is in both buckets")
    header = dict(unprotected)
    header.update(protected)
    claims = decode_cbor(bytes(payload))
    if not isinstance(claims, dict):
        raise ValueError("claims must decode to a map")
    return {
        "header": header,
        "protected": bytes(protected_bytes),
        "payload": bytes(payload),
        "tag": bytes(tag),
        "claims": claims,
    }


def check_header(header, policy):
    """Apply the algorithm, critical and key identifier rules."""
    if not isinstance(header, dict):
        raise ValueError("header must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    algorithm = header.get(ALG)
    if isinstance(algorithm, bool) or not isinstance(algorithm, int):
        return _bad("alg")
    allowed = policy.get("algs", (5,))
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("policy algs must be a non-empty sequence")
    if algorithm not in allowed:
        return _bad("alg")
    if CRIT in header:
        crit = header[CRIT]
        if not isinstance(crit, list) or crit:
            return _bad("crit")
    if KID in header:
        kid = header[KID]
        if not isinstance(kid, (bytes, bytearray)) or not kid:
            return _bad("kid")
    return {"ok": True, "reason": None}


def verify_mac(protected, payload, tag, key, algorithm):
    """Recompute the authentication tag over the COSE structure."""
    if not isinstance(protected, (bytes, bytearray)):
        raise ValueError("protected header must be bytes")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("payload must be bytes")
    if not isinstance(tag, (bytes, bytearray)):
        raise ValueError("tag must be bytes")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError("key must be non-empty bytes")
    digest = DIGESTS.get(algorithm)
    if digest is None:
        raise ValueError("algorithm is not supported")
    to_be_macced = encode_cbor(["MAC", bytes(protected), bytes(payload)])
    expected = hmac.new(bytes(key), to_be_macced, digest).digest()
    return hmac.compare_digest(expected, bytes(tag))


def _integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_claims(claims, policy):
    """Evaluate the registered claim labels."""
    if not isinstance(claims, dict):
        raise ValueError("claims must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    now = policy.get("now")
    if not _integer(now):
        raise ValueError("policy needs an integer now")
    leeway = policy.get("leeway", 0)
    if not _integer(leeway) or leeway < 0:
        raise ValueError("leeway must be at least zero")
    for label in claims:
        if not _integer(label):
            return _bad("claims")
    if claims.get(ISS) != policy.get("issuer"):
        return _bad("iss")
    subject = claims.get(SUB)
    if not isinstance(subject, str) or not subject:
        return _bad("sub")
    if "subject" in policy and subject != policy["subject"]:
        return _bad("sub")
    audience = policy.get("audience")
    claimed = claims.get(AUD)
    if isinstance(claimed, str):
        if claimed != audience:
            return _bad("aud")
    elif isinstance(claimed, list):
        if not claimed or any(not isinstance(item, str) for item in claimed):
            return _bad("aud")
        if audience not in claimed:
            return _bad("aud")
    else:
        return _bad("aud")
    expires = claims.get(EXP)
    issued = claims.get(IAT)
    if not _integer(expires):
        return _bad("exp")
    if now >= expires + leeway:
        return _bad("exp")
    if issued is not None:
        if not _integer(issued):
            return _bad("iat")
        if issued > now + leeway:
            return _bad("iat")
        if expires <= issued:
            return _bad("exp")
    not_before = claims.get(NBF)
    if not_before is not None:
        if not _integer(not_before):
            return _bad("nbf")
        if now + leeway < not_before:
            return _bad("nbf")
    if CTI in claims:
        token_id = claims[CTI]
        if not isinstance(token_id, (bytes, bytearray)) or len(token_id) != CTI_LENGTH:
            return _bad("cti")
    return {"ok": True, "reason": None}


def claim_digest(claims):
    """Fold one claim map into a stable identifier."""
    if not isinstance(claims, dict):
        raise ValueError("claims must be a mapping")
    canonical = encode_cbor(claims)
    return hashlib.sha256(canonical).hexdigest()[:32]


def _no(reason):
    return {"ok": False, "reason": reason, "claims": None, "alg": None, "digest": None}


def validate(token, policy, key):
    """Run the acceptance pipeline and report the first failing stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    try:
        parsed = parse_cwt(token)
    except ValueError:
        return _no("tag")
    header = check_header(parsed["header"], policy)
    if not header["ok"]:
        return _no(header["reason"])
    algorithm = parsed["header"][ALG]
    try:
        mac_ok = verify_mac(
            parsed["protected"], parsed["payload"], parsed["tag"], key, algorithm
        )
    except ValueError:
        return _no("mac")
    if not mac_ok:
        return _no("mac")
    claims = check_claims(parsed["claims"], policy)
    if not claims["ok"]:
        return _no(claims["reason"])
    return {
        "ok": True,
        "reason": None,
        "claims": dict(parsed["claims"]),
        "alg": algorithm,
        "digest": claim_digest(parsed["claims"]),
    }