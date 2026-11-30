"""Public contract tests for TPM2 quote verification."""

from __future__ import annotations

import hashlib

import pytest

from tpmquote import (
    advance_quote,
    check_attest,
    evaluate_clock,
    open_quote,
    parse_attest,
    parse_pcr_selection,
    pcr_digest,
    verify_quote,
)

PCR_A = "a" * 64
PCR_SHA1 = "1" * 40
NONCE = "aabbccdd"


def make_quote(pcr_digest, nonce, selection="sha256:0"):
    return {
        "attest": {
            "magic": "ff544347",
            "type": "8018",
            "qualified_signer": "0" * 64,
            "extra_data": nonce,
            "pcr_digest": pcr_digest,
            "pcr_selection": selection,
            "firmware_version": 1,
        },
        "previous_clock": {"clock": 1000, "reset_count": 3, "safe": True},
        "clock": {"clock": 1200, "reset_count": 3, "safe": True},
    }


def test_selections_are_canonical() -> None:
    assert parse_pcr_selection("sha256:0,1,7;sha1:0") == {
        "sha256": [0, 1, 7],
        "sha1": [0],
    }
    with pytest.raises(ValueError):
        parse_pcr_selection("SHA256:0")
    with pytest.raises(ValueError):
        parse_pcr_selection("sha256:24")


def test_pcr_digest_uses_bytes_in_bank_order() -> None:
    selection = parse_pcr_selection("sha256:0;sha1:0")
    values = {"sha1": [PCR_SHA1], "sha256": [PCR_A]}
    expected = hashlib.sha256(bytes.fromhex(PCR_SHA1) + bytes.fromhex(PCR_A)).hexdigest()
    assert pcr_digest(selection, values) == expected


def test_attestation_structure_is_pinned() -> None:
    good = parse_attest(make_quote(PCR_A, NONCE)["attest"])
    assert good["magic"] == "ff544347"
    with pytest.raises(ValueError):
        parse_attest({**make_quote(PCR_A, NONCE)["attest"], "magic": "FF544347"})
    with pytest.raises(ValueError):
        check_attest({**good, "type": "8019"})
    with pytest.raises(ValueError):
        check_attest({**good, "extra_data": "aa" * 65})


def test_clock_rollbacks_are_refused() -> None:
    previous = {"clock": 1000, "reset_count": 3, "safe": True}
    with pytest.raises(ValueError):
        evaluate_clock(previous, {"clock": 900, "reset_count": 3, "safe": True})
    with pytest.raises(ValueError):
        evaluate_clock(previous, {"clock": 1200, "reset_count": 2, "safe": True})


def test_quote_verification_flow() -> None:
    digest = hashlib.sha256(bytes.fromhex(PCR_A)).hexdigest()
    values = {"sha256": [PCR_A]}
    quote = make_quote(digest, NONCE)
    assert verify_quote(quote, values, NONCE)["verified"] is True
    late = make_quote(digest, NONCE)
    late["clock"] = {"clock": 10, "reset_count": 3, "safe": True}
    with pytest.raises(ValueError):
        verify_quote(late, values, NONCE)
    session = open_quote(quote, values, NONCE)
    with pytest.raises(ValueError):
        advance_quote(
            session,
            "verified",
            {"previous": quote["previous_clock"], "current": quote["clock"]},
        )
    assert session["stage"] == "received"