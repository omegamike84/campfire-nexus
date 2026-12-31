"""Post-Quantum Hybrid signature verification & secret encryption for campfire-nexus.

Matches ``campfire-server/src/campfire_server/pqc.py`` byte-for-byte:
- OpenSSL 3.5+ / 4.x ``libcrypto`` (via ``ctypes``) for NIST FIPS 204 ``ML-DSA-65``
- ``cryptography`` (OpenSSL-backed) for ``Ed25519``, ``AES-256-GCM``, ``HKDF-SHA384``
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from campfire_nexus.ssrf import (
    SsrfValidationError,
    normalize_hostname,
    validate_and_resolve_callback_url,
)

# ---------------------------------------------------------------------------
# Protocol Constants (MUST match campfire-server & PROTOCOL.md v0.11)
# ---------------------------------------------------------------------------

PQC_SUITE_VERSION: Final[str] = "mlkem768-mldsa65-aes256gcm-v1"
SERVER_CARD_SIG_DOMAIN: Final[bytes] = b"campfire-server-card-v1|"
UNLIST_PROOF_SIG_DOMAIN: Final[bytes] = b"campfire-nexus-unlist-v1|"
COMMUNITY_ROOT_DOMAIN: Final[bytes] = b"campfire-community-root-v1|"
COMMUNITY_MIGRATION_SIG_DOMAIN: Final[bytes] = b"campfire-community-migration-v1|"
CONSTELLATION_VOUCHER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-voucher-v1|"
CONSTELLATION_ROSTER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-roster-v1|"
CONSTELLATION_MESH_SYNC_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-mesh-sync-v1|"
CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-locator-v1|"
CONSTELLATION_BAN_TOMBSTONE_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-ban-tombstone-v1|"
NEXUS_IDENTITY_INFO: Final[bytes] = b"campfire-nexus-identity-v1"
NEXUS_CONTACT_INFO: Final[bytes] = b"campfire-nexus-contact-v1"
NEXUS_CONTACT_HKDF_SALT: Final[bytes] = b"campfire-nexus-v1"

ED25519_PUB_LEN: Final[int] = 32
ED25519_PRIV_LEN: Final[int] = 32
ED25519_SIG_LEN: Final[int] = 64
MLDSA65_PUB_LEN: Final[int] = 1952
MLDSA65_PRIV_LEN: Final[int] = 4032
MLDSA65_SIG_LEN: Final[int] = 3309

HYBRID_SIG_PUB_LEN: Final[int] = ED25519_PUB_LEN + MLDSA65_PUB_LEN  # 1984 B
HYBRID_SIG_PRIV_LEN: Final[int] = ED25519_PRIV_LEN + MLDSA65_PRIV_LEN  # 4064 B
HYBRID_SIG_LEN: Final[int] = ED25519_SIG_LEN + MLDSA65_SIG_LEN  # 3373 B

AES256GCM_KEY_LEN: Final[int] = 32
AES256GCM_NONCE_LEN: Final[int] = 12
FINGERPRINT_HEX_LEN: Final[int] = 96

MAX_TAGS: Final[int] = 12
MAX_LISTED_ROOMS: Final[int] = 32
MAX_LINKED_PORTALS: Final[int] = 64
MAX_PUBLIC_LINK_LEN: Final[int] = 512
MAX_COMMUNITY_NAME_LEN: Final[int] = 120
MAX_DESCRIPTION_LEN: Final[int] = 500
MAX_COMMUNITY_STEWARDS: Final[int] = 16
MAX_MIGRATION_REASON_LEN: Final[int] = 256
MAX_MIGRATION_SEQ: Final[int] = 2_147_483_647
_REQUIRED_MIGRATION_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "community_id",
        "issued_at",
        "monotonic_seq",
        "new_api_base_url",
        "new_domain",
        "new_server_sig_fp",
        "new_server_sig_pub",
        "old_domain",
        "reason",
        "threshold",
    }
)

_TAG_RE = re.compile(r"^[a-z0-9-]{1,24}$")
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_ALLOWED_ROOM_TYPES: Final[frozenset[str]] = frozenset({"text", "video", "campfire"})
_ALLOWED_FED_ACCESS: Final[frozenset[str]] = frozenset(
    {"federated_public", "federated_allowlist", "peered_only", "open_guests"}
)
_REQUIRED_ROOM_KEYS: Final[frozenset[str]] = frozenset(
    {
        "channel_id",
        "name",
        "type",
        "scene_id",
        "theme_tag",
        "federation_access",
        "occupant_count",
        "max_occupants",
    }
)


class NexusCryptoError(Exception):
    """Base error for Nexus cryptographic operations."""


class PqcBackendError(NexusCryptoError):
    """Raised when the native OpenSSL 3.5+ ML-DSA-65 backend is unavailable."""


class CardVerificationError(NexusCryptoError):
    """Raised when a Server Card envelope or unlist proof fails verification."""


class _OpenSslVerifyBackend:
    """Thin ctypes binding to OpenSSL 3.5+ / 4.x EVP ML-DSA-65 verification."""

    def __init__(self) -> None:
        self._lib = self._load_libcrypto()
        self._bind_symbols()
        self.version: str = self._lib.OpenSSL_version(0).decode("utf-8", errors="replace")
        self._verify_pqc_support()

    @staticmethod
    def _load_libcrypto() -> ctypes.CDLL:
        candidates: list[str] = []
        env_path = os.environ.get("CAMPFIRE_LIBCRYPTO_PATH")
        if env_path:
            candidates.append(env_path)
        found = ctypes.util.find_library("crypto")
        if found:
            candidates.append(found)
        candidates.extend(
            [
                "libcrypto.so.4",
                "libcrypto.so.3",
                "libcrypto.so",
                "libcrypto.3.dylib",
                "libcrypto.dylib",
                "libcrypto-3-x64.dll",
            ]
        )
        errors: list[str] = []
        for name in candidates:
            try:
                return ctypes.CDLL(name)
            except OSError as exc:
                errors.append(f"{name}: {exc}")
        raise PqcBackendError(
            "Unable to load OpenSSL 3.5+ libcrypto for ML-DSA-65: " + "; ".join(errors)
        )

    def _bind_symbols(self) -> None:
        lib = self._lib
        c_void_p = ctypes.c_void_p
        c_char_p = ctypes.c_char_p
        c_size_t = ctypes.c_size_t
        c_int = ctypes.c_int
        c_ulong = ctypes.c_ulong

        lib.OpenSSL_version.argtypes = [c_int]
        lib.OpenSSL_version.restype = c_char_p

        lib.ERR_get_error.argtypes = []
        lib.ERR_get_error.restype = c_ulong
        lib.ERR_error_string_n.argtypes = [c_ulong, c_char_p, c_size_t]
        lib.ERR_error_string_n.restype = None

        lib.EVP_PKEY_Q_keygen.argtypes = [c_void_p, c_char_p, c_char_p]
        lib.EVP_PKEY_Q_keygen.restype = c_void_p
        lib.EVP_PKEY_free.argtypes = [c_void_p]
        lib.EVP_PKEY_free.restype = None

        size_p = ctypes.POINTER(c_size_t)
        lib.EVP_PKEY_get_octet_string_param.argtypes = [
            c_void_p,
            c_char_p,
            c_void_p,
            c_size_t,
            size_p,
        ]
        lib.EVP_PKEY_get_octet_string_param.restype = c_int

        lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key_ex.restype = c_void_p

        lib.EVP_PKEY_new_raw_private_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key_ex.restype = c_void_p

        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = c_void_p
        lib.EVP_MD_CTX_free.argtypes = [c_void_p]
        lib.EVP_MD_CTX_free.restype = None

        lib.EVP_DigestSignInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestSignInit_ex.restype = c_int
        lib.EVP_DigestSign.argtypes = [c_void_p, c_void_p, size_p, c_void_p, c_size_t]
        lib.EVP_DigestSign.restype = c_int

        lib.EVP_DigestVerifyInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestVerifyInit_ex.restype = c_int
        lib.EVP_DigestVerify.argtypes = [c_void_p, c_void_p, c_size_t, c_void_p, c_size_t]
        lib.EVP_DigestVerify.restype = c_int

    def _drain_errors(self) -> str:
        messages: list[str] = []
        buf = ctypes.create_string_buffer(256)
        while True:
            code = self._lib.ERR_get_error()
            if code == 0:
                break
            self._lib.ERR_error_string_n(code, buf, len(buf))
            messages.append(buf.value.decode("utf-8", errors="replace"))
        return "; ".join(messages) if messages else "unknown OpenSSL error"

    def _verify_pqc_support(self) -> None:
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-DSA-65")
        if not pkey:
            raise PqcBackendError(
                f"Loaded OpenSSL ({self.version}) does not support ML-DSA-65: "
                f"{self._drain_errors()}. OpenSSL 3.5+ is required."
            )
        self._lib.EVP_PKEY_free(pkey)

    def _get_param_bytes(self, pkey: int, param: bytes, expected_len: int) -> bytes:
        out_len = ctypes.c_size_t(0)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, None, 0, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to query {param.decode()} length: {self._drain_errors()}"
            )
        buf = ctypes.create_string_buffer(out_len.value)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, buf, out_len.value, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to extract {param.decode()} bytes: {self._drain_errors()}"
            )
        return buf.raw

    def mldsa65_keygen(self) -> tuple[bytes, bytes]:
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-DSA-65")
        if not pkey:
            raise PqcBackendError(f"ML-DSA-65 keygen failed: {self._drain_errors()}")
        try:
            pub = self._get_param_bytes(pkey, b"pub", MLDSA65_PUB_LEN)
            priv = self._get_param_bytes(pkey, b"priv", MLDSA65_PRIV_LEN)
            return pub, priv
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_sign(self, priv_bytes: bytes, message: bytes) -> bytes:
        if len(priv_bytes) != MLDSA65_PRIV_LEN:
            raise ValueError(
                f"ML-DSA-65 private key must be {MLDSA65_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-DSA-65", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(f"Invalid ML-DSA-65 private key: {self._drain_errors()}")
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                raise PqcBackendError(f"EVP_MD_CTX_new failed: {self._drain_errors()}")
            if (
                self._lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, pkey, None)
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSignInit_ex failed: {self._drain_errors()}"
                )
            sig_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_DigestSign(
                    mctx, None, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSign size query failed: {self._drain_errors()}"
                )
            sig_buf = ctypes.create_string_buffer(sig_len.value)
            if (
                self._lib.EVP_DigestSign(
                    mctx, sig_buf, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(f"ML-DSA-65 DigestSign failed: {self._drain_errors()}")
            sig = sig_buf.raw[: sig_len.value]
            if len(sig) != MLDSA65_SIG_LEN:
                raise PqcBackendError(
                    f"Unexpected ML-DSA-65 signature length: {len(sig)}"
                )
            return sig
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_verify(self, pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
        if len(pub_bytes) != MLDSA65_PUB_LEN or len(sig_bytes) != MLDSA65_SIG_LEN:
            return False
        pkey = self._lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ML-DSA-65", None, pub_bytes, len(pub_bytes)
        )
        if not pkey:
            self._drain_errors()
            return False
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                self._drain_errors()
                return False
            if (
                self._lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pkey, None)
                != 1
            ):
                self._drain_errors()
                return False
            rc = self._lib.EVP_DigestVerify(
                mctx, sig_bytes, len(sig_bytes), message, len(message)
            )
            if rc != 1:
                self._drain_errors()
                return False
            return True
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)


_BACKEND: _OpenSslVerifyBackend | None = None
_BACKEND_LOCK = threading.Lock()


def get_pqc_backend() -> _OpenSslVerifyBackend:
    global _BACKEND
    if _BACKEND is None:
        with _BACKEND_LOCK:
            if _BACKEND is None:
                _BACKEND = _OpenSslVerifyBackend()
    return _BACKEND


# ---------------------------------------------------------------------------
# Core Cryptographic Helpers
# ---------------------------------------------------------------------------


def canonical_json_compact(payload: dict[str, Any]) -> bytes:
    """Produce canonical deterministic JSON signing bytes matching PROTOCOL.md v0.11."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def canonical_json_utf8(payload: Any) -> bytes:
    """Produce canonical deterministic UTF-8 JSON bytes for Phase 15 community crypto."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def decode_b64_exact(encoded: str, expected_len: int, field_name: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise CardVerificationError(f"{field_name} must be a non-empty base64 string")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CardVerificationError(f"{field_name} is not valid base64") from exc
    if len(raw) != expected_len:
        raise CardVerificationError(
            f"{field_name} must decode to exactly {expected_len} bytes, got {len(raw)}"
        )
    return raw


def generate_hybrid_sig_keypair() -> tuple[bytes, bytes]:
    """Generate a Hybrid Ed25519 + ML-DSA-65 signing keypair (1984 B pub, 4064 B priv)."""
    ed_priv_obj = Ed25519PrivateKey.generate()
    ed_priv = ed_priv_obj.private_bytes_raw()
    ed_pub = ed_priv_obj.public_key().public_bytes_raw()
    ml_pub, ml_priv = get_pqc_backend().mldsa65_keygen()
    return ed_pub + ml_pub, ed_priv + ml_priv


def hybrid_sign(
    ik_sig_priv: bytes,
    message: bytes,
    domain_prefix: bytes,
) -> bytes:
    """Sign ``domain_prefix || message`` with BOTH Ed25519 and ML-DSA-65."""
    if len(ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(
            f"ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(ik_sig_priv)}"
        )
    signing_input = domain_prefix + message
    ed_priv = Ed25519PrivateKey.from_private_bytes(ik_sig_priv[:ED25519_PRIV_LEN])
    ed_sig = ed_priv.sign(signing_input)
    ml_sig = get_pqc_backend().mldsa65_sign(ik_sig_priv[ED25519_PRIV_LEN:], signing_input)
    return ed_sig + ml_sig


def _derive_identity_key(secret_key: str) -> bytes:
    raw = secret_key.strip().encode("utf-8")
    if not raw:
        raise NexusCryptoError("NEXUS_SECRET_KEY is required to protect Nexus identity key")
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=AES256GCM_KEY_LEN,
        salt=NEXUS_CONTACT_HKDF_SALT,
        info=NEXUS_IDENTITY_INFO,
    )
    return hkdf.derive(raw)


def encrypt_nexus_identity_key(
    secret_key: str,
    nexus_id: str,
    priv_bytes: bytes,
) -> tuple[bytes, bytes]:
    """Encrypt the Nexus node's hybrid signing private key with AES-256-GCM."""
    key = _derive_identity_key(secret_key)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = f"campfire-nexus-identity-v1|{nexus_id}".encode()
    ct = AESGCM(key).encrypt(nonce, priv_bytes, aad)
    return ct, nonce


def decrypt_nexus_identity_key(
    secret_key: str,
    nexus_id: str,
    ciphertext: bytes,
    nonce: bytes,
) -> bytes:
    """Decrypt the Nexus node's hybrid signing private key."""
    key = _derive_identity_key(secret_key)
    aad = f"campfire-nexus-identity-v1|{nexus_id}".encode()
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise NexusCryptoError("Failed to decrypt Nexus identity private key") from exc


def sig_fingerprint_sha384(ik_sig_pub: bytes) -> bytes:
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise ValueError(
            f"ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(ik_sig_pub)}"
        )
    return hashlib.sha384(ik_sig_pub).digest()


def sig_verify(
    ik_sig_pub: bytes,
    message: bytes,
    signature: bytes,
    domain_prefix: bytes = SERVER_CARD_SIG_DOMAIN,
) -> bool:
    """Verify BOTH Ed25519 and ML-DSA-65 over ``domain_prefix || message``."""
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN or len(signature) != HYBRID_SIG_LEN:
        return False

    backend = get_pqc_backend()
    signing_input = domain_prefix + message

    ed_pub_bytes = ik_sig_pub[:ED25519_PUB_LEN]
    ml_pub_bytes = ik_sig_pub[ED25519_PUB_LEN:]
    ed_sig = signature[:ED25519_SIG_LEN]
    ml_sig = signature[ED25519_SIG_LEN:]

    ed_ok = False
    try:
        Ed25519PublicKey.from_public_bytes(ed_pub_bytes).verify(ed_sig, signing_input)
        ed_ok = True
    except (InvalidSignature, ValueError):
        ed_ok = False

    ml_ok = backend.mldsa65_verify(ml_pub_bytes, signing_input, ml_sig)
    return ed_ok and ml_ok


def _derive_contact_key(secret_key: str) -> bytes:
    if not secret_key:
        raise NexusCryptoError("NEXUS_SECRET_KEY is required to encrypt/decrypt admin contacts")
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=AES256GCM_KEY_LEN,
        salt=NEXUS_CONTACT_HKDF_SALT,
        info=NEXUS_CONTACT_INFO,
    )
    return hkdf.derive(secret_key.encode("utf-8"))


def encrypt_admin_contact(secret_key: str, domain: str, contact: str) -> tuple[bytes, bytes]:
    """Encrypt private admin contact info with AES-256-GCM bound to domain AAD."""
    key = _derive_contact_key(secret_key)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = b"campfire-nexus-contact-aad-v1|" + normalize_hostname(domain).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, contact.encode("utf-8"), aad)
    return ciphertext, nonce


def decrypt_admin_contact(
    secret_key: str, domain: str, ciphertext: bytes, nonce: bytes
) -> str:
    """Decrypt private admin contact info bound to domain AAD."""
    key = _derive_contact_key(secret_key)
    aad = b"campfire-nexus-contact-aad-v1|" + normalize_hostname(domain).encode("utf-8")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise NexusCryptoError("Failed to decrypt admin contact (invalid key or tag)") from exc
    return plaintext.decode("utf-8")


# ---------------------------------------------------------------------------
# Server Card & Self-Unlist Proof Verification (PROTOCOL.md v0.11)
# ---------------------------------------------------------------------------


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def format_utc_iso(epoch_seconds: int) -> str:
    """Format a UTC epoch second timestamp as canonical ISO-8601 ending with ``Z``."""
    return (
        datetime.fromtimestamp(int(epoch_seconds), tz=UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _parse_utc_iso(raw: Any, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise CardVerificationError(f"{field_name} must be a non-empty ISO-8601 UTC string")
    text = raw.strip()
    if text.endswith("Z"):
        iso_text = text[:-1] + "+00:00"
    elif text.endswith("+00:00"):
        iso_text = text
    else:
        raise CardVerificationError(
            f"{field_name} must be UTC ISO-8601 (ending in Z or +00:00)"
        )
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise CardVerificationError(f"{field_name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise CardVerificationError(f"{field_name} must be UTC")
    return parsed.astimezone(UTC)


def normalize_card_domain(raw_domain: str) -> str:
    if not isinstance(raw_domain, str):
        raise CardVerificationError("card.domain must be a string")
    domain = raw_domain.strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        raise CardVerificationError("card.domain must be 1..253 characters")
    if _has_control_or_whitespace(domain) or any(
        ch in domain for ch in (":", "/", "\\", "@", "#", "?", "%")
    ):
        raise CardVerificationError("card.domain contains forbidden characters or port")
    if not _DOMAIN_RE.fullmatch(domain):
        raise CardVerificationError("card.domain is not a valid lowercase hostname")
    return domain


def _validate_listed_rooms(raw_rooms: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_rooms, list):
        raise CardVerificationError("card.listed_rooms must be a list")
    if len(raw_rooms) > MAX_LISTED_ROOMS:
        raise CardVerificationError(
            f"card.listed_rooms exceeds max {MAX_LISTED_ROOMS} items"
        )
    for room in raw_rooms:
        if not isinstance(room, dict):
            raise CardVerificationError("Each entry in card.listed_rooms must be an object")
        if room.get("is_private"):
            raise CardVerificationError("card.listed_rooms must not contain private rooms")
        if not _REQUIRED_ROOM_KEYS.issubset(room.keys()):
            raise CardVerificationError("card.listed_rooms entry is missing required fields")
        if not isinstance(room["channel_id"], str) or not room["channel_id"]:
            raise CardVerificationError("listed_rooms.channel_id must be a non-empty string")
        if not isinstance(room["name"], str) or not (1 <= len(room["name"]) <= 100):
            raise CardVerificationError("listed_rooms.name must be 1..100 chars")
        if room["type"] not in _ALLOWED_ROOM_TYPES:
            raise CardVerificationError(
                "listed_rooms.type must be text, video, or campfire"
            )
        if room["scene_id"] is not None and not isinstance(room["scene_id"], str):
            raise CardVerificationError("listed_rooms.scene_id must be a string or null")
        if room["theme_tag"] is not None and not isinstance(room["theme_tag"], str):
            raise CardVerificationError("listed_rooms.theme_tag must be a string or null")
        if room["federation_access"] not in _ALLOWED_FED_ACCESS:
            raise CardVerificationError(
                "listed_rooms.federation_access must be federated_public, "
                "federated_allowlist, peered_only, or open_guests"
            )
        occ = room["occupant_count"]
        max_occ = room["max_occupants"]
        if isinstance(occ, bool) or not isinstance(occ, int) or occ < 0:
            raise CardVerificationError(
                "listed_rooms.occupant_count must be a non-negative int"
            )
        if isinstance(max_occ, bool) or not isinstance(max_occ, int) or not (2 <= max_occ <= 16):
            raise CardVerificationError("listed_rooms.max_occupants must be in 2..16")
    return raw_rooms


def _extract_peer_domains(raw_portals: Any) -> tuple[str, ...]:
    if not isinstance(raw_portals, list):
        raise CardVerificationError("card.linked_portals must be a list of strings")
    if len(raw_portals) > MAX_LINKED_PORTALS:
        raise CardVerificationError(
            f"card.linked_portals exceeds max {MAX_LINKED_PORTALS} entries"
        )
    peers: list[str] = []
    seen: set[str] = set()
    for entry in raw_portals:
        if (
            not isinstance(entry, str)
            or entry != entry.lower()
            or not _DOMAIN_RE.fullmatch(entry)
        ):
            raise CardVerificationError(f"Invalid card.linked_portals domain: {entry!r}")
        if entry not in seen:
            seen.add(entry)
            peers.append(entry)
    return tuple(peers)


def _validate_public_link(public_link: Any) -> str | None:
    if public_link is None:
        return None
    if not isinstance(public_link, str):
        raise CardVerificationError("card.public_link must be null or an https:// URL string")
    cleaned = public_link.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_PUBLIC_LINK_LEN:
        raise CardVerificationError(
            f"card.public_link exceeds max length of {MAX_PUBLIC_LINK_LEN} characters"
        )
    if _has_control_or_whitespace(cleaned):
        raise CardVerificationError("card.public_link contains control characters or whitespace")
    if "#" in cleaned:
        raise CardVerificationError("card.public_link must not contain fragments (#)")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise CardVerificationError("card.public_link is malformed") from exc
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise CardVerificationError("card.public_link must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CardVerificationError("card.public_link must not contain userinfo credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CardVerificationError("card.public_link contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise CardVerificationError("card.public_link contains an invalid port")
    return cleaned


def _validate_int_field(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CardVerificationError(f"{field_name} must be an integer")
    return value


@dataclass(frozen=True, slots=True)
class VerifiedServerCard:
    domain: str
    api_base_url: str
    community_name: str
    description: str
    tags: tuple[str, ...]
    public_link: str | None
    require_invite: bool
    server_sig_public_key: bytes
    server_sig_fingerprint_sha384: str
    listed_rooms: list[dict[str, Any]]
    linked_portals: tuple[str, ...]
    issued_at: int
    expires_at: int
    card: dict[str, Any]
    signature_b64: str
    community_id: str | None = None


def verify_server_card_envelope(
    card: Any,
    signature_b64: Any,
    *,
    allowlist: tuple[str, ...] = (),
    max_ttl_seconds: int = 86400,
    max_clock_skew_seconds: int = 300,
    now: int | None = None,
) -> VerifiedServerCard:
    """Verify a PQ-signed Campfire Server Card envelope per PROTOCOL.md v0.11."""
    if not isinstance(card, dict):
        raise CardVerificationError("Envelope 'card' must be a JSON object")
    if not isinstance(signature_b64, str):
        raise CardVerificationError("Envelope 'signature' must be a base64 string")

    schema_version = _validate_int_field(card.get("schema_version"), "card.schema_version")
    if schema_version != 1:
        raise CardVerificationError("Unsupported card.schema_version (expected 1)")

    raw_domain = card.get("domain")
    if (
        not isinstance(raw_domain, str)
        or raw_domain != raw_domain.lower()
        or not _DOMAIN_RE.fullmatch(raw_domain)
    ):
        raise CardVerificationError("card.domain must be a valid lowercase hostname")
    domain = raw_domain

    raw_api_url = card.get("api_base_url")
    if not isinstance(raw_api_url, str) or not raw_api_url.strip():
        raise CardVerificationError("card.api_base_url must be a non-empty URL string")
    try:
        normalized_api_url, _ = validate_and_resolve_callback_url(
            raw_api_url,
            allowlist=allowlist,
            resolve_dns=False,
            allow_query=False,
        )
    except SsrfValidationError as exc:
        raise CardVerificationError(f"card.api_base_url rejected: {exc}") from exc

    parsed_api = urlsplit(normalized_api_url)
    if parsed_api.query:
        raise CardVerificationError("card.api_base_url must not contain query parameters")
    api_host = normalize_hostname(parsed_api.hostname or "")
    if api_host != domain and not api_host.endswith(f".{domain}"):
        raise CardVerificationError(
            "card.api_base_url host must match card.domain or be a subdomain of it"
        )

    community_name = card.get("community_name")
    if not isinstance(community_name, str) or not community_name.strip():
        raise CardVerificationError("card.community_name must be a non-empty string")
    if len(community_name) > MAX_COMMUNITY_NAME_LEN:
        raise CardVerificationError(
            f"card.community_name exceeds {MAX_COMMUNITY_NAME_LEN} characters"
        )

    description = card.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION_LEN:
        raise CardVerificationError(
            f"card.description must be a string <= {MAX_DESCRIPTION_LEN} characters"
        )

    raw_tags = card.get("tags", [])
    if not isinstance(raw_tags, list) or len(raw_tags) > MAX_TAGS:
        raise CardVerificationError(f"card.tags must be a list of at most {MAX_TAGS} items")
    tags: list[str] = []
    for tag in raw_tags:
        if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag):
            raise CardVerificationError(
                "Each tag in card.tags must match ^[a-z0-9-]{1,24}$"
            )
        tags.append(tag)

    public_link = _validate_public_link(card.get("public_link"))

    require_invite = card.get("require_invite")
    if not isinstance(require_invite, bool):
        raise CardVerificationError("card.require_invite must be a boolean")

    pub_b64 = card.get("server_sig_public_key")
    pub_bytes = decode_b64_exact(pub_b64, HYBRID_SIG_PUB_LEN, "card.server_sig_public_key")

    fp_hex = card.get("server_sig_fingerprint_sha384")
    if not isinstance(fp_hex, str) or not _HEX96_RE.fullmatch(fp_hex):
        raise CardVerificationError(
            "card.server_sig_fingerprint_sha384 must be a 96-char lowercase hex string"
        )
    computed_fp = sig_fingerprint_sha384(pub_bytes).hex()
    if not hmac.compare_digest(computed_fp, fp_hex):
        raise CardVerificationError("card.server_sig_fingerprint_sha384 mismatch")

    listed_rooms = _validate_listed_rooms(card.get("listed_rooms", []))

    linked_portals = _extract_peer_domains(card.get("linked_portals", []))

    raw_community_id = card.get("community_id")
    community_id: str | None = None
    if raw_community_id is not None:
        if not isinstance(raw_community_id, str) or not _HEX96_RE.fullmatch(raw_community_id):
            raise CardVerificationError(
                "card.community_id must be a 96-char lowercase hex string"
            )
        community_id = raw_community_id

    issued_dt = _parse_utc_iso(card.get("issued_at"), "card.issued_at")
    expires_dt = _parse_utc_iso(card.get("expires_at"), "card.expires_at")
    current_ts = int(time.time()) if now is None else int(now)
    ref_now = datetime.fromtimestamp(current_ts, tz=UTC)

    ttl = (expires_dt - issued_dt).total_seconds()
    if ttl <= 0 or ttl > max_ttl_seconds:
        raise CardVerificationError(
            f"card TTL must satisfy 0 < expires_at - issued_at <= {max_ttl_seconds}"
        )
    if issued_dt > ref_now + timedelta(seconds=max_clock_skew_seconds):
        raise CardVerificationError("card.issued_at is too far in the future")
    if expires_dt <= ref_now:
        raise CardVerificationError("Server card has expired")
    issued_at = int(issued_dt.timestamp())
    expires_at = int(expires_dt.timestamp())

    sig_bytes = decode_b64_exact(signature_b64, HYBRID_SIG_LEN, "signature")
    canonical_bytes = canonical_json_compact(card)
    if not sig_verify(pub_bytes, canonical_bytes, sig_bytes, domain_prefix=SERVER_CARD_SIG_DOMAIN):
        raise CardVerificationError("Invalid Hybrid Ed25519+ML-DSA-65 server card signature")

    return VerifiedServerCard(
        domain=domain,
        api_base_url=normalized_api_url.rstrip("/"),
        community_name=community_name.strip(),
        description=description,
        tags=tuple(tags),
        public_link=public_link,
        require_invite=require_invite,
        server_sig_public_key=pub_bytes,
        server_sig_fingerprint_sha384=computed_fp,
        listed_rooms=listed_rooms,
        linked_portals=linked_portals,
        issued_at=issued_at,
        expires_at=expires_at,
        card=card,
        signature_b64=signature_b64,
        community_id=community_id,
    )


def verify_unlist_proof(
    *,
    action: str,
    domain: str,
    timestamp: int,
    nonce: str,
    signature_b64: str,
    expected_domain: str,
    stored_sig_pub: bytes,
    max_clock_skew_seconds: int = 300,
    now: int | None = None,
) -> tuple[str, str, int]:
    """Verify a PQ-signed self-unlist proof under UNLIST_PROOF_SIG_DOMAIN."""
    if action != "unlist":
        raise CardVerificationError("Unlist proof action must be 'unlist'")
    norm_domain = normalize_card_domain(domain)
    norm_expected = normalize_card_domain(expected_domain)
    if norm_domain != norm_expected:
        raise CardVerificationError("Unlist proof domain does not match URL path domain")
    ts = _validate_int_field(timestamp, "timestamp")
    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - ts) > max_clock_skew_seconds:
        raise CardVerificationError("Unlist proof timestamp outside allowed skew window")
    if (
        not isinstance(nonce, str)
        or not (8 <= len(nonce) <= 128)
        or _has_control_or_whitespace(nonce)
    ):
        raise CardVerificationError("Unlist proof nonce must be 8..128 non-whitespace chars")

    sig_bytes = decode_b64_exact(signature_b64, HYBRID_SIG_LEN, "signature")
    payload = {
        "action": "unlist",
        "domain": domain,
        "timestamp": ts,
        "nonce": nonce,
    }
    canonical_bytes = canonical_json_compact(payload)
    if not sig_verify(
        stored_sig_pub,
        canonical_bytes,
        sig_bytes,
        domain_prefix=UNLIST_PROOF_SIG_DOMAIN,
    ):
        raise CardVerificationError("Invalid Hybrid Ed25519+ML-DSA-65 unlist proof signature")
    return norm_domain, nonce, ts


# ---------------------------------------------------------------------------
# Phase 15 Community Root Identity & M-of-N Domain Migration Verification
# ---------------------------------------------------------------------------


def compute_community_id(threshold: int, stewards: Sequence[str]) -> str:
    """Compute canonical SHA-384 community_id from M-of-N steward SHA-384 fingerprints."""
    thresh = _validate_int_field(threshold, "threshold")
    if isinstance(stewards, (str, bytes)) or not isinstance(stewards, Sequence):
        raise CardVerificationError("stewards must be a sequence of 96-char hex fingerprints")
    fps: list[str] = []
    seen: set[str] = set()
    for fp in stewards:
        if not isinstance(fp, str) or not _HEX96_RE.fullmatch(fp):
            raise CardVerificationError(
                "Each steward fingerprint must be a 96-char lowercase hex string"
            )
        if fp in seen:
            raise CardVerificationError("Duplicate steward fingerprint in community root")
        seen.add(fp)
        fps.append(fp)
    if not (1 <= thresh <= len(fps) <= MAX_COMMUNITY_STEWARDS):
        raise CardVerificationError(
            f"threshold and steward count must satisfy 1 <= threshold <= N <= "
            f"{MAX_COMMUNITY_STEWARDS}"
        )
    sorted_fps = sorted(fps)
    root_bytes = COMMUNITY_ROOT_DOMAIN + canonical_json_utf8(
        {"steward_fingerprints": sorted_fps, "threshold": thresh}
    )
    return hashlib.sha384(root_bytes).hexdigest()


@dataclass(frozen=True, slots=True)
class VerifiedMigrationCertificate:
    community_id: str
    old_domain: str
    new_domain: str
    new_api_base_url: str
    new_server_sig_public_key: bytes
    new_server_sig_fingerprint_sha384: str
    monotonic_seq: int
    threshold: int
    issued_at: int
    reason: str
    payload: dict[str, Any]
    steward_fingerprints: tuple[str, ...]
    verified_signers: tuple[str, ...]


def verify_migration_certificate(
    cert_payload: Any,
    stewards: Any,
    quorum_sigs: Any,
    *,
    allowlist: tuple[str, ...] = (),
    max_clock_skew_seconds: int = 300,
    now: int | None = None,
) -> VerifiedMigrationCertificate:
    """Verify an M-of-N Hybrid Ed25519+ML-DSA-65 DomainMigrationCertificate."""
    if not isinstance(cert_payload, dict):
        raise CardVerificationError("cert_payload must be a JSON object")

    missing = _REQUIRED_MIGRATION_PAYLOAD_KEYS - cert_payload.keys()
    if missing:
        raise CardVerificationError(
            f"cert_payload missing required fields: {', '.join(sorted(missing))}"
        )
    extra = cert_payload.keys() - _REQUIRED_MIGRATION_PAYLOAD_KEYS
    if extra:
        raise CardVerificationError(
            f"cert_payload has unexpected fields: {', '.join(sorted(extra))}"
        )

    community_id = cert_payload["community_id"]
    if not isinstance(community_id, str) or not _HEX96_RE.fullmatch(community_id):
        raise CardVerificationError(
            "cert_payload.community_id must be a 96-char lowercase hex string"
        )

    old_domain = cert_payload["old_domain"]
    if (
        not isinstance(old_domain, str)
        or old_domain != old_domain.lower()
        or not _DOMAIN_RE.fullmatch(old_domain)
    ):
        raise CardVerificationError("cert_payload.old_domain must be a valid lowercase hostname")

    new_domain = cert_payload["new_domain"]
    if (
        not isinstance(new_domain, str)
        or new_domain != new_domain.lower()
        or not _DOMAIN_RE.fullmatch(new_domain)
    ):
        raise CardVerificationError("cert_payload.new_domain must be a valid lowercase hostname")

    raw_api_url = cert_payload["new_api_base_url"]
    if not isinstance(raw_api_url, str) or not raw_api_url.strip():
        raise CardVerificationError("cert_payload.new_api_base_url must be a non-empty URL string")
    try:
        normalized_api_url, _ = validate_and_resolve_callback_url(
            raw_api_url,
            allowlist=allowlist,
            resolve_dns=False,
            allow_query=False,
        )
    except SsrfValidationError as exc:
        raise CardVerificationError(f"cert_payload.new_api_base_url rejected: {exc}") from exc

    parsed_api = urlsplit(normalized_api_url)
    if parsed_api.query or parsed_api.fragment:
        raise CardVerificationError(
            "cert_payload.new_api_base_url must not contain query or fragment"
        )
    api_host = normalize_hostname(parsed_api.hostname or "")
    if api_host != new_domain and not api_host.endswith(f".{new_domain}"):
        raise CardVerificationError(
            "cert_payload.new_api_base_url host must match new_domain or be a subdomain of it"
        )

    new_pub_bytes = decode_b64_exact(
        cert_payload["new_server_sig_pub"],
        HYBRID_SIG_PUB_LEN,
        "cert_payload.new_server_sig_pub",
    )
    new_fp = cert_payload["new_server_sig_fp"]
    if not isinstance(new_fp, str) or not _HEX96_RE.fullmatch(new_fp):
        raise CardVerificationError(
            "cert_payload.new_server_sig_fp must be a 96-char lowercase hex string"
        )
    computed_new_fp = sig_fingerprint_sha384(new_pub_bytes).hex()
    if not hmac.compare_digest(computed_new_fp, new_fp):
        raise CardVerificationError("cert_payload.new_server_sig_fp mismatch")

    monotonic_seq = _validate_int_field(
        cert_payload["monotonic_seq"], "cert_payload.monotonic_seq"
    )
    if not (1 <= monotonic_seq <= MAX_MIGRATION_SEQ):
        raise CardVerificationError(
            f"cert_payload.monotonic_seq must be in 1..{MAX_MIGRATION_SEQ}"
        )

    threshold = _validate_int_field(cert_payload["threshold"], "cert_payload.threshold")
    if not (1 <= threshold <= MAX_COMMUNITY_STEWARDS):
        raise CardVerificationError(
            f"cert_payload.threshold must be in 1..{MAX_COMMUNITY_STEWARDS}"
        )

    reason = cert_payload["reason"]
    if not isinstance(reason, str) or len(reason) > MAX_MIGRATION_REASON_LEN:
        raise CardVerificationError(
            f"cert_payload.reason must be a string <= {MAX_MIGRATION_REASON_LEN} characters"
        )

    raw_issued_at = cert_payload["issued_at"]
    if isinstance(raw_issued_at, bool):
        raise CardVerificationError(
            "cert_payload.issued_at must be a UTC ISO-8601 string or epoch int"
        )
    if isinstance(raw_issued_at, int):
        if raw_issued_at <= 0:
            raise CardVerificationError("cert_payload.issued_at must be positive")
        issued_at = raw_issued_at
        issued_dt = datetime.fromtimestamp(issued_at, tz=UTC)
    else:
        issued_dt = _parse_utc_iso(raw_issued_at, "cert_payload.issued_at")
        issued_at = int(issued_dt.timestamp())

    current_ts = int(time.time()) if now is None else int(now)
    ref_now = datetime.fromtimestamp(current_ts, tz=UTC)
    if issued_dt > ref_now + timedelta(seconds=max_clock_skew_seconds):
        raise CardVerificationError("cert_payload.issued_at is too far in the future")

    if not isinstance(stewards, list) or not (1 <= len(stewards) <= MAX_COMMUNITY_STEWARDS):
        raise CardVerificationError(
            f"stewards must be a list of 1..{MAX_COMMUNITY_STEWARDS} steward entries"
        )
    steward_map: dict[str, bytes] = {}
    for entry in stewards:
        if not isinstance(entry, dict):
            raise CardVerificationError("Each entry in stewards must be an object")
        st_fp = entry.get("steward_sig_fp")
        if not isinstance(st_fp, str) or not _HEX96_RE.fullmatch(st_fp):
            raise CardVerificationError(
                "stewards.steward_sig_fp must be a 96-char lowercase hex string"
            )
        if st_fp in steward_map:
            raise CardVerificationError("Duplicate steward_sig_fp in stewards")
        st_pub = decode_b64_exact(
            entry.get("steward_sig_pub"),
            HYBRID_SIG_PUB_LEN,
            "stewards.steward_sig_pub",
        )
        computed_st_fp = sig_fingerprint_sha384(st_pub).hex()
        if not hmac.compare_digest(computed_st_fp, st_fp):
            raise CardVerificationError("stewards.steward_sig_fp mismatch with steward_sig_pub")
        steward_map[st_fp] = st_pub

    expected_community_id = compute_community_id(threshold, list(steward_map.keys()))
    if not hmac.compare_digest(expected_community_id, community_id):
        raise CardVerificationError(
            "cert_payload.community_id does not match threshold and stewards"
        )

    if (
        not isinstance(quorum_sigs, list)
        or not (1 <= len(quorum_sigs) <= MAX_COMMUNITY_STEWARDS)
    ):
        raise CardVerificationError(
            f"quorum_sigs must be a list of 1..{MAX_COMMUNITY_STEWARDS} signature entries"
        )

    signing_bytes = canonical_json_utf8(cert_payload)
    seen_signers: set[str] = set()
    verified_signers: list[str] = []
    for entry in quorum_sigs:
        if not isinstance(entry, dict):
            raise CardVerificationError("Each entry in quorum_sigs must be an object")
        signer_fp = entry.get("steward_fp")
        if not isinstance(signer_fp, str) or not _HEX96_RE.fullmatch(signer_fp):
            raise CardVerificationError(
                "quorum_sigs.steward_fp must be a 96-char lowercase hex string"
            )
        if signer_fp in seen_signers:
            raise CardVerificationError("Duplicate steward_fp in quorum_sigs")
        st_pub = steward_map.get(signer_fp)
        if st_pub is None:
            raise CardVerificationError("quorum_sigs contains unknown steward_fp")
        sig_bytes = decode_b64_exact(
            entry.get("signature"),
            HYBRID_SIG_LEN,
            "quorum_sigs.signature",
        )
        if not sig_verify(
            st_pub,
            signing_bytes,
            sig_bytes,
            domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN,
        ):
            raise CardVerificationError(
                "Invalid Hybrid Ed25519+ML-DSA-65 migration certificate signature"
            )
        seen_signers.add(signer_fp)
        verified_signers.append(signer_fp)

    if len(verified_signers) < threshold:
        raise CardVerificationError(
            f"Insufficient quorum signatures: got {len(verified_signers)}, require {threshold}"
        )

    return VerifiedMigrationCertificate(
        community_id=community_id,
        old_domain=old_domain,
        new_domain=new_domain,
        new_api_base_url=normalized_api_url.rstrip("/"),
        new_server_sig_public_key=new_pub_bytes,
        new_server_sig_fingerprint_sha384=computed_new_fp,
        monotonic_seq=monotonic_seq,
        threshold=threshold,
        issued_at=issued_at,
        reason=reason,
        payload=cert_payload,
        steward_fingerprints=tuple(sorted(steward_map.keys())),
        verified_signers=tuple(verified_signers),
    )
