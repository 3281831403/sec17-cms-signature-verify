"""Public acceptance tests for CMS SignedData verification."""

from __future__ import annotations

import hashlib

import pytest

from cmsverify import (
    STAGES,
    apply_policy,
    check_attrs,
    check_digest,
    check_signature,
    compile_policy,
    profile,
    resolve_cert,
    run_cms,
)

OID = "1.2.840.113549.1.7.1"


def canonical(attrs):
    return ";".join("{}={}".format(key, attrs[key]) for key in sorted(attrs))


def sign(trusted, attrs):
    material = "{}|{}|{}".format(trusted["subject"], trusted["serial"], canonical(attrs))
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:32]


def doc(**over):
    raw = {
        "trusted": [
            {
                "subject": "CN=signer",
                "issuer": "CN=ExampleCA",
                "serial": "0a1b2c3d",
                "not_before": 900,
                "not_after": 2000,
            }
        ],
        "allowed_digests": ["sha256"],
        "max_skew": 300,
        "policy_oid": "1.2.3.4",
    }
    raw.update(over)
    return {"cms": raw}


def attrs(**over):
    raw = {
        "messageDigest": hashlib.sha256(bytes.fromhex("deadbeef")).hexdigest(),
        "contentType": OID,
        "signingTime": 1500,
    }
    raw.update(over)
    return raw


def data(**over):
    trusted = doc()["cms"]["trusted"][0]
    values = attrs()
    raw = {
        "version": 1,
        "digest_algorithm": "sha256",
        "encap_type": OID,
        "econtent": "deadbeef",
        "signer": {
            "subject": "CN=signer",
            "issuer": "CN=ExampleCA",
            "serial": "0a1b2c3d",
            "signed_attrs": values,
            "signature": sign(trusted, values),
        },
    }
    raw.update(over)
    return raw


def test_signed_envelope_is_accepted_end_to_end():
    state = run_cms(doc(), data(), 1600)
    assert state["state"] == "accepted" and state["stages"] == list(STAGES)
    assert state["digest"] == hashlib.sha256(bytes.fromhex("deadbeef")).hexdigest()
    assert state["attributes"] == ["contentType", "messageDigest", "signingTime"]
    assert profile()["digests"] == ["sha256", "sha384"]

    blocked = run_cms(doc(allowed_digests=["sha384"]), data(), 1600)
    assert blocked["state"] == "skipped" and blocked["reason"] == "digest_algorithm"


def test_content_digest_attribute_binds_the_content():
    stale = data(econtent="cafebabe")
    state = run_cms(doc(), stale, 1600)
    assert state["state"] == "skipped" and state["reason"] == "message_digest"
    assert state["stages"] == list(STAGES[:4])


def test_content_type_attribute_must_match_the_encapsulation():
    wrong = data()
    wrong["signer"]["signed_attrs"] = attrs(contentType="1.2.3")
    wrong["signer"]["signature"] = sign(doc()["cms"]["trusted"][0], wrong["signer"]["signed_attrs"])
    state = run_cms(doc(), wrong, 1600)
    assert state["state"] == "skipped" and state["reason"] == "content_type"


def test_signer_identity_and_certificate_window():
    forged = data()
    forged["signer"]["issuer"] = "CN=OtherCA"
    forged["signer"]["signature"] = sign(doc()["cms"]["trusted"][0], forged["signer"]["signed_attrs"])
    state = run_cms(doc(), forged, 1600)
    assert state["state"] == "skipped" and state["stage"] == "cert"

    assert run_cms(doc(max_skew=600), data(), 900)["state"] == "accepted"
    assert run_cms(doc(max_skew=600), data(), 2000)["state"] == "accepted"
    late = run_cms(doc(max_skew=600), data(), 2001)
    assert late["state"] == "skipped" and late["reason"] == "validity"


def test_signature_covers_the_canonical_attributes_in_full():
    body = data()
    body["signer"]["signature"] = body["signer"]["signature"][:16] + "0" * 16
    cut = run_cms(doc(), body, 1600)
    assert cut["state"] == "skipped" and cut["reason"] == "signature"

    skewed = data()
    skewed["signer"]["signed_attrs"] = attrs(signingTime=1999)
    skewed["signer"]["signature"] = sign(doc()["cms"]["trusted"][0], skewed["signer"]["signed_attrs"])
    assert run_cms(doc(), skewed, 1600)["reason"] == "signing_time"
    with pytest.raises(ValueError):
        compile_policy(doc(max_skew=601))