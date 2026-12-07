"""Security regression tests covering every clause of the CMS verify spec.

Threat model: the attacker can rewrite every byte of the envelope but holds no
trusted private key.  Each test asserts either a rejection at the exact stage
that should detect the tampering, or an acceptance record whose promises can be
re-checked independently.
"""

from __future__ import annotations

import copy
import hashlib

from cmsverify import STAGES, run_cms

OID = "1.2.840.113549.1.7.1"
ECONTENT = "deadbeef"


def canonical(attrs):
    return ";".join("{}={}".format(key, attrs[key]) for key in sorted(attrs))


def sign(cert, attrs):
    material = "{}|{}|{}".format(cert["subject"], cert["serial"], canonical(attrs))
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


def trusted_entry():
    return doc()["cms"]["trusted"][0]


def attrs(**over):
    raw = {
        "messageDigest": hashlib.sha256(bytes.fromhex(ECONTENT)).hexdigest(),
        "contentType": OID,
        "signingTime": 1500,
    }
    raw.update(over)
    return raw


def data(**over):
    values = attrs()
    raw = {
        "version": 1,
        "digest_algorithm": "sha256",
        "encap_type": OID,
        "econtent": ECONTENT,
        "signer": {
            "subject": "CN=signer",
            "issuer": "CN=ExampleCA",
            "serial": "0a1b2c3d",
            "signed_attrs": values,
            "signature": sign(trusted_entry(), values),
        },
    }
    raw.update(over)
    return raw


def re_sign(envelope, cert=None):
    cert = cert or trusted_entry()
    envelope["signer"]["signature"] = sign(cert, envelope["signer"]["signed_attrs"])
    return envelope


# --------------------------------------------------------------------- identity
def test_issuer_mismatch_alone_is_rejected_at_cert_stage():
    forged = data()
    forged["signer"]["issuer"] = "CN=OtherCA"
    re_sign(forged)
    state = run_cms(doc(), forged, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "cert"
    assert state["stages"] == list(STAGES[:2])


def test_serial_mismatch_alone_is_rejected_at_cert_stage():
    forged = data()
    forged["signer"]["serial"] = "0f0f0f0f"
    re_sign(forged)
    state = run_cms(doc(), forged, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "cert"
    assert state["reason"] == "signer"


def test_unknown_subject_is_unknown_cert():
    forged = data()
    forged["signer"]["subject"] = "CN=stranger"
    re_sign(forged)
    state = run_cms(doc(), forged, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "cert"
    assert state["reason"] == "unknown_cert"


def test_two_trust_entries_with_same_subject_still_require_full_triple():
    policy = doc()
    rogue = {
        "subject": "CN=signer",
        "issuer": "CN=RogueCA",
        "serial": "11223344",
        "not_before": 0,
        "not_after": 10 ** 9,
    }
    policy["cms"]["trusted"].append(rogue)
    forged = data()
    forged["signer"]["issuer"] = "CN=RogueCA"
    forged["signer"]["serial"] = "11223344"
    re_sign(forged, rogue)
    # The rogue entry is itself trusted, so its genuine envelope is accepted.
    assert run_cms(policy, forged, 1600)["state"] == "accepted"
    # A serial matching neither row is still rejected at the cert stage, even
    # though the subject alone would have matched two entries.
    forged["signer"]["serial"] = "99999999"
    re_sign(forged)
    state = run_cms(policy, forged, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "cert"
    assert state["reason"] == "signer"


# ------------------------------------------------------------- validity window
def test_certificate_validity_is_a_closed_interval():
    policy = doc(max_skew=600)
    # signingTime 1500 sits exactly 600 away from both boundary stamps.
    assert run_cms(policy, data(), 900)["state"] == "accepted"
    assert run_cms(policy, data(), 2000)["state"] == "accepted"


def test_one_second_outside_the_validity_window_is_rejected():
    policy = doc(max_skew=600)
    early = run_cms(policy, data(), 899)
    late = run_cms(policy, data(), 2001)
    for state in (early, late):
        assert state["state"] == "skipped"
        assert state["stage"] == "cert"
        assert state["reason"] == "validity"
        assert state["stages"] == list(STAGES[:2])


# --------------------------------------------------------- mandatory attributes
def test_empty_signed_attrs_dict_is_malformed_not_unsigned():
    envelope = data()
    envelope["signer"]["signed_attrs"] = {}
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "rejected"
    assert state["stage"] == "attrs"
    assert state["reason"] == "malformed_attributes"
    assert state["stages"] == list(STAGES[:3])


def test_missing_any_mandatory_attribute_is_malformed():
    for dropped in ("messageDigest", "contentType", "signingTime"):
        envelope = data()
        values = attrs()
        del values[dropped]
        envelope["signer"]["signed_attrs"] = values
        re_sign(envelope)
        state = run_cms(doc(), envelope, 1600)
        assert state["state"] == "rejected" and state["stage"] == "attrs", dropped


def test_unknown_extra_attribute_is_malformed():
    envelope = data()
    values = attrs()
    values["extra"] = "boom"
    envelope["signer"]["signed_attrs"] = values
    re_sign(envelope)
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "rejected" and state["stage"] == "attrs"


# ------------------------------------------------------------- contentType bind
def test_content_type_must_match_encapsulation_character_for_character():
    envelope = data()
    envelope["signer"]["signed_attrs"] = attrs(contentType=OID + ".0")
    re_sign(envelope)
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "attrs"
    assert state["reason"] == "content_type"
    assert state["stages"] == list(STAGES[:3])


# -------------------------------------------------------------- messageDigest
def test_message_digest_must_equal_content_digest_under_declared_algorithm():
    stale = data(econtent="cafebabe")
    state = run_cms(doc(), stale, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "digest"
    assert state["reason"] == "message_digest"
    assert state["stages"] == list(STAGES[:4])


def test_forged_digest_attribute_is_detected_even_if_content_untouched():
    envelope = data()
    good = hashlib.sha256(bytes.fromhex(ECONTENT)).hexdigest()
    forged_digest = ("0" if good[0] != "0" else "1") + good[1:]
    envelope["signer"]["signed_attrs"] = attrs(messageDigest=forged_digest)
    re_sign(envelope)
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "skipped" and state["reason"] == "message_digest"


def test_repackaged_content_with_rebuilt_digest_fails_at_signature():
    # Attacker swaps content and re-binds the digest attribute, but cannot
    # recompute the signature over the new canonical attribute string.
    envelope = data(econtent="cafebabe")
    envelope["signer"]["signed_attrs"] = attrs(
        messageDigest=hashlib.sha256(bytes.fromhex("cafebabe")).hexdigest()
    )
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "sig"
    assert state["reason"] == "signature"


def test_sha384_path_uses_the_declared_algorithm_end_to_end():
    digest384 = hashlib.sha384(bytes.fromhex(ECONTENT)).hexdigest()
    values = attrs(messageDigest=digest384)
    envelope = {
        "version": 1,
        "digest_algorithm": "sha384",
        "encap_type": OID,
        "econtent": ECONTENT,
        "signer": {
            "subject": "CN=signer",
            "issuer": "CN=ExampleCA",
            "serial": "0a1b2c3d",
            "signed_attrs": values,
            "signature": sign(trusted_entry(), values),
        },
    }
    policy = doc(allowed_digests=["sha384"])
    state = run_cms(policy, envelope, 1600)
    assert state["state"] == "accepted"
    assert state["digest"] == digest384


# ------------------------------------------------------------- signature check
def test_signature_compare_is_whole_string_not_prefix():
    body = data()
    good = body["signer"]["signature"]
    # Flip only the final hex char: identical 31-char prefix, different string.
    body["signer"]["signature"] = good[:-1] + ("0" if good[-1] != "0" else "1")
    state = run_cms(doc(), body, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "sig"
    assert state["reason"] == "signature"
    assert state["stages"] == list(STAGES[:5])


def test_canonical_material_sorts_attributes_by_type():
    # Dict insertion order must not matter: canonicalization sorts by key.
    values = attrs()
    reordered = {key: values[key] for key in reversed(list(values))}
    envelope = data()
    envelope["signer"]["signed_attrs"] = reordered
    envelope["signer"]["signature"] = sign(trusted_entry(), reordered)
    assert run_cms(doc(), envelope, 1600)["state"] == "accepted"


def test_signature_material_binds_subject_and_serial():
    envelope = data()
    other_cert = dict(trusted_entry(), serial="77777777")
    envelope["signer"]["signature"] = sign(other_cert, envelope["signer"]["signed_attrs"])
    # Identity triple still resolves, but the signature was built over a
    # different serial inside the signed material: the sig stage must catch it.
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "sig"
    assert state["reason"] == "signature"


# --------------------------------------------------------------- freshness
def test_signing_time_window_is_inclusive_at_both_ends():
    for stamp in (1300, 1900):
        envelope = data()
        envelope["signer"]["signed_attrs"] = attrs(signingTime=stamp)
        re_sign(envelope)
        assert run_cms(doc(), envelope, 1600)["state"] == "accepted", stamp


def test_signing_time_one_second_beyond_the_skew_is_rejected():
    for stamp in (1299, 1901):
        envelope = data()
        envelope["signer"]["signed_attrs"] = attrs(signingTime=stamp)
        re_sign(envelope)
        state = run_cms(doc(), envelope, 1600)
        assert state["state"] == "skipped", stamp
        assert state["reason"] == "signing_time", stamp
        assert state["stage"] == "attrs", stamp


def test_zero_skew_requires_exactly_now():
    policy = doc(max_skew=0)
    envelope = data()
    envelope["signer"]["signed_attrs"] = attrs(signingTime=1600)
    re_sign(envelope)
    assert run_cms(policy, envelope, 1600)["state"] == "accepted"
    envelope["signer"]["signed_attrs"] = attrs(signingTime=1601)
    re_sign(envelope)
    state = run_cms(policy, envelope, 1600)
    assert state["state"] == "skipped" and state["reason"] == "signing_time"


# --------------------------------------------------------- digest allowlist
def test_digest_policy_is_a_positive_allowlist():
    # sha256 envelope against a policy allowing only sha384 is refused at policy.
    state = run_cms(doc(allowed_digests=["sha384"]), data(), 1600)
    assert state["state"] == "skipped"
    assert state["stage"] == "policy"
    assert state["reason"] == "digest_algorithm"
    assert state["stages"] == list(STAGES)


def test_undeclared_digest_algorithm_is_malformed_envelope():
    envelope = data(digest_algorithm="md5")
    state = run_cms(doc(), envelope, 1600)
    assert state["state"] == "rejected"
    assert state["stage"] == "cert"
    assert state["reason"] == "malformed_envelope"


# --------------------------------------------------------- stage reporting
def test_parse_failure_reports_only_the_parse_stage():
    bad = doc()
    del bad["cms"]["policy_oid"]
    state = run_cms(bad, data(), 1600)
    assert state["state"] == "rejected"
    assert state["stage"] == "parse"
    assert state["stages"] == list(STAGES[:1])
    assert state["accepted"] is False


# --------------------------------------------------------- input immutability
def test_inputs_are_not_mutated_on_acceptance_and_on_every_rejection():
    cases = [
        (doc(), data(), 1600),
        (doc(), data(econtent="cafebabe"), 1600),
        (doc(max_skew=600), data(), 2001),
        (doc(allowed_digests=["sha384"]), data(), 1600),
    ]
    for policy, envelope, now in cases:
        policy_before = copy.deepcopy(policy)
        envelope_before = copy.deepcopy(envelope)
        run_cms(policy, envelope, now)
        assert policy == policy_before
        assert envelope == envelope_before


# --------------------------------------------------------- determinism
def test_repeated_execution_is_identical_and_check_is_reproducible():
    first = run_cms(doc(), data(), 1600)
    second = run_cms(doc(), data(), 1600)
    assert first == second
    expected_check = "cms_" + hashlib.sha256(
        "{}|{}|{}".format(
            trusted_entry()["serial"],
            first["digest"],
            data()["signer"]["signature"],
        ).encode("ascii")
    ).hexdigest()[:20]
    assert first["check"] == expected_check


# --------------------------------------------------------- acceptance record
def test_acceptance_record_carries_every_promised_field():
    state = run_cms(doc(), data(), 1600)
    assert state["state"] == "accepted" and state["accepted"] is True
    assert state["subject"] == "CN=signer"
    assert state["serial"] == "0a1b2c3d"
    assert state["digest"] == hashlib.sha256(bytes.fromhex(ECONTENT)).hexdigest()
    assert state["content_type"] == OID
    assert state["signing_time"] == 1500
    assert state["attributes"] == ["contentType", "messageDigest", "signingTime"]
    assert state["check"].startswith("cms_") and len(state["check"]) == 24
    assert state["stages"] == list(STAGES)
