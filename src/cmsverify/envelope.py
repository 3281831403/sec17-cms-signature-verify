"""CMS SignedData verification for an inbound signed envelope.

Stages run in order: policy compile, certificate resolution, signed attribute
check, content digest check, signature check, acceptance policy.  The signer is
resolved by the full (issuer, serial) pair from the trust list, the signed
attributes must bind the content type and a content digest, and the signature
must cover the canonical attribute set rather than the raw content.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid cms signature"
STAGES = ("parse", "cert", "attrs", "digest", "sig", "policy")
DIGESTS = ("sha256", "sha384")
NAME = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9.-]{1,62}$")
SERIAL = re.compile(r"^[0-9a-f]{8,40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
OID = re.compile(r"^[0-9]+(\.[0-9]+){1,12}$")
TRUST_KEYS = ("subject", "issuer", "serial", "not_before", "not_after")
DATA_KEYS = ("version", "digest_algorithm", "encap_type", "econtent", "signer")
SIGNER_KEYS = ("subject", "issuer", "serial", "signed_attrs", "signature")
ATTR_KEYS = ("messageDigest", "contentType", "signingTime")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report stage order, digest suites and the clock envelope."""
    return {
        "stages": list(STAGES),
        "digests": list(DIGESTS),
        "skew": [0, 600],
        "trusted": [1, 3],
    }


def _canonical(attrs):
    return ";".join("{}={}".format(key, attrs[key]) for key in sorted(attrs))


def _content_digest(econtent, algorithm="sha256"):
    raw = bytes.fromhex(econtent)
    if algorithm == "sha384":
        return hashlib.sha384(raw).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def _signature_material(cert, attrs):
    return "{}|{}|{}".format(cert["subject"], cert["serial"], _canonical(attrs))


def _expected_signature(cert, attrs):
    return hashlib.sha256(_signature_material(cert, attrs).encode("ascii")).hexdigest()[:32]


def compile_policy(document):
    """Compile the trust list and the acceptance policy."""
    if not isinstance(document, dict) or set(document) != {"cms"}:
        _fail()
    raw = _exact(document["cms"], ("trusted", "allowed_digests", "max_skew", "policy_oid"))
    trusted = []
    seen = []
    for item in _items(raw["trusted"], 1, 3):
        entry = _exact(item, TRUST_KEYS)
        for key in ("subject", "issuer"):
            if NAME.match(_text(entry[key], 71)) is None:
                _fail()
        if SERIAL.match(_text(entry["serial"], 40, 8)) is None:
            _fail()
        _int(entry["not_before"], 0, 10 ** 9)
        _int(entry["not_after"], 0, 10 ** 9)
        if entry["not_after"] <= entry["not_before"]:
            _fail()
        triple = (entry["subject"], entry["issuer"], entry["serial"])
        if triple in seen:
            _fail()
        seen.append(triple)
        trusted.append(dict(entry))
    allowed = []
    for item in _items(raw["allowed_digests"], 1, 2):
        if item not in DIGESTS or item in allowed:
            _fail()
        allowed.append(item)
    skew = _int(raw["max_skew"], 0, 600)
    oid = _text(raw["policy_oid"], 40)
    if OID.match(oid) is None:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "trusted": trusted,
        "allowed_digests": allowed,
        "max_skew": skew,
        "policy_oid": oid,
    }


def resolve_cert(parsed, data, now):
    """Resolve the signer certificate from the trust list and check its window."""
    if parsed.get("state") != "parsed":
        return parsed
    item = _exact(data, DATA_KEYS)
    if item["version"] != 1:
        _fail()
    if item["digest_algorithm"] not in DIGESTS:
        _fail()
    encap = _text(item["encap_type"], 40)
    if OID.match(encap) is None:
        _fail()
    econtent = _text(item["econtent"], 128, 4)
    if len(econtent) % 2 or re.match(r"^[0-9a-f]+$", econtent) is None:
        _fail()
    signer = _exact(item["signer"], SIGNER_KEYS)
    for key in ("subject", "issuer"):
        if NAME.match(_text(signer[key], 71)) is None:
            _fail()
    if SERIAL.match(_text(signer["serial"], 40, 8)) is None:
        _fail()
    if HEX32.match(_text(signer["signature"], 32)) is None:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    match = None
    for cert in parsed["trusted"]:
        if (
            cert["subject"] == signer["subject"]
            and cert["issuer"] == signer["issuer"]
            and cert["serial"] == signer["serial"]
        ):
            match = cert
            break
    if match is None:
        if any(cert["subject"] == signer["subject"] for cert in parsed["trusted"]):
            return _skip("cert", "signer")
        return _skip("cert", "unknown_cert")
    if stamp < match["not_before"] or stamp > match["not_after"]:
        return _skip("cert", "validity")
    state = dict(parsed)
    state.update(
        {
            "state": "certed",
            "stage": "cert",
            "stages": list(STAGES[:2]),
            "cert": match,
            "econtent": econtent,
            "encap_type": encap,
            "algorithm": item["digest_algorithm"],
            "signer": {
                "subject": signer["subject"],
                "issuer": signer["issuer"],
                "serial": signer["serial"],
                "signed_attrs": signer["signed_attrs"],
                "signature": signer["signature"],
            },
            "now": stamp,
        }
    )
    return state


def check_attrs(certed):
    """Validate the mandatory signed attributes and their clock envelope."""
    if certed.get("state") != "certed":
        return certed
    raw = certed["signer"]["signed_attrs"]
    if not isinstance(raw, dict) or not raw:
        _fail()
    attrs = _exact(raw, ATTR_KEYS)
    content_type = _text(attrs["contentType"], 40)
    if OID.match(content_type) is None:
        _fail()
    if content_type != certed["encap_type"]:
        return _skip("attrs", "content_type")
    digest = _text(attrs["messageDigest"], 96)
    if certed["algorithm"] == "sha384":
        if re.match(r"^[0-9a-f]{96}$", digest) is None:
            _fail()
    elif HEX64.match(digest) is None:
        _fail()
    signing_time = _int(attrs["signingTime"], 0, 10 ** 9)
    skew = certed["max_skew"]
    now = certed["now"]
    if signing_time < now - skew or signing_time > now + skew:
        return _skip("attrs", "signing_time")
    state = dict(certed)
    state.update(
        {
            "state": "attrsed",
            "stage": "attrs",
            "stages": list(STAGES[:3]),
            "signed_attrs": attrs,
            "canonical": _canonical(attrs),
        }
    )
    return state


def check_digest(attrsed):
    """Require the messageDigest attribute to match the content."""
    if attrsed.get("state") != "attrsed":
        return attrsed
    actual = _content_digest(attrsed["econtent"], attrsed["algorithm"])
    if attrsed["signed_attrs"]["messageDigest"] != actual:
        return _skip("digest", "message_digest")
    state = dict(attrsed)
    state.update({"state": "digested", "stage": "digest", "stages": list(STAGES[:4]), "digest": actual})
    return state


def check_signature(digested):
    """Verify the signature over the canonical attribute set."""
    if digested.get("state") != "digested":
        return digested
    expected = _expected_signature(digested["cert"], digested["signed_attrs"])
    if digested["signer"]["signature"] != expected:
        return _skip("sig", "signature")
    state = dict(digested)
    state.update({"state": "signed", "stage": "sig", "stages": list(STAGES[:5])})
    return state


def apply_policy(signed):
    """Apply the digest allowlist and emit the acceptance record."""
    if signed.get("state") != "signed":
        return signed
    if signed["algorithm"] not in signed["allowed_digests"]:
        return _skip("policy", "digest_algorithm")
    attrs = signed["signed_attrs"]
    return {
        "state": "accepted",
        "stage": "policy",
        "stages": list(STAGES),
        "accepted": True,
        "subject": signed["cert"]["subject"],
        "serial": signed["cert"]["serial"],
        "digest": signed["digest"],
        "content_type": attrs["contentType"],
        "signing_time": attrs["signingTime"],
        "attributes": sorted(attrs),
        "check": "cms_" + hashlib.sha256(
            "{}|{}|{}".format(signed["cert"]["serial"], signed["digest"], signed["signer"]["signature"]).encode("ascii")
        ).hexdigest()[:20],
    }


def run_cms(document, data, now):
    """Drive parse, cert, attrs, digest, sig and policy in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        certed = resolve_cert(parsed, data, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("cert", "malformed_envelope")
    if certed["state"] != "certed":
        return certed
    try:
        attrsed = check_attrs(certed)
    except (ValueError, TypeError, KeyError):
        return _rejected("attrs", "malformed_attributes")
    if attrsed["state"] != "attrsed":
        return attrsed
    try:
        digested = check_digest(attrsed)
    except (ValueError, TypeError, KeyError):
        return _rejected("digest", "malformed_digest")
    if digested["state"] != "digested":
        return digested
    try:
        signed = check_signature(digested)
    except (ValueError, TypeError, KeyError):
        return _rejected("sig", "malformed_signature")
    if signed["state"] != "signed":
        return signed
    try:
        return apply_policy(signed)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_policy_state")