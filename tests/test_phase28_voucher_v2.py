"""Phase 28 tests for compact cfv2. Constellation voucher codec on campfire-nexus."""

from __future__ import annotations

import base64
import json
import time

import pytest

from campfire_nexus.constellation import (
    VOUCHER_V2_PREFIX,
    decode_constellation_voucher_header,
    encode_constellation_voucher_v2,
    sign_constellation_voucher,
    verify_constellation_voucher,
)
from campfire_nexus.pqc import (
    CardVerificationError,
    generate_hybrid_sig_keypair,
    sig_fingerprint_sha384,
)


def test_nexus_cfv2_roundtrip_and_proxy_size() -> None:
    pub, priv = generate_hybrid_sig_keypair()
    nid = sig_fingerprint_sha384(pub).hex().lower()
    srv_fp = "cd" * 48
    now = int(time.time())
    env = sign_constellation_voucher(
        issuer_priv=priv,
        issuer_nexus_id=nid,
        issuer_nexus_url="https://nexus.example.org",
        domain="alpha.example.org",
        community_id=None,
        api_base_url="https://alpha.example.org",
        server_sig_fingerprint_sha384=srv_fp,
        issued_at=now,
        expires_at=now + 21600,
    )
    cfv2 = encode_constellation_voucher_v2(env)
    assert cfv2.startswith(VOUCHER_V2_PREFIX)
    assert len(cfv2) < 4900

    decoded = decode_constellation_voucher_header(cfv2)
    verified = verify_constellation_voucher(decoded, pub, now=now)
    assert verified == env["voucher"]

    # Legacy v1 header remains readable.
    v1_hdr = base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")
    assert decode_constellation_voucher_header(v1_hdr)["voucher"] == env["voucher"]

    # Tampered signature / malformed format rejected.
    with pytest.raises(CardVerificationError):
        decode_constellation_voucher_header("cfv2.onlytwo")
    with pytest.raises(CardVerificationError):
        decode_constellation_voucher_header("not-base64!!!")
