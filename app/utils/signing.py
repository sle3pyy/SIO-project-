"""
Centralized signing utilities for system-issued tokens (clearance/role).

Loads an asymmetric key pair from disk and provides helpers to sign and verify
payloads. Keys are expected to be configured via environment variables:
    SIGNING_PRIVATE_KEY_PATH - PEM encoded private key (no password)
    SIGNING_PUBLIC_KEY_PATH  - PEM encoded public key
"""

import base64
import os
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key


class SigningKeyError(RuntimeError):
    """Raised when signing keys are misconfigured or missing."""


def _read_key_bytes(env_var: str) -> bytes:
    path = os.getenv(env_var)
    default = Path(__file__).resolve().parents[1] / "signing_keys"
    filename = "signing_private.pem" if "PRIVATE" in env_var else "signing_public.pem"
    candidates = []

    if path:
        candidates.append(Path(path))
    candidates.append(default / filename)

    for key_path in candidates:
        if key_path.exists():
            return key_path.read_bytes()

    raise SigningKeyError(f"Signing key file not found at {candidates[0]}. Tried fallback {candidates[1]}")


@lru_cache(maxsize=1)
def get_private_key() -> rsa.RSAPrivateKey:
    """Load and cache the RSA private key used for signing."""
    key_bytes = _read_key_bytes("SIGNING_PRIVATE_KEY_PATH")
    try:
        key = load_pem_private_key(key_bytes, password=None)
    except Exception as exc:  # pragma: no cover - defensive
        raise SigningKeyError(f"Failed to load signing private key: {exc}") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise SigningKeyError("Signing private key must be an RSA key.")
    return key


@lru_cache(maxsize=1)
def get_public_key():
    """Load and cache the RSA public key used for verification."""
    key_bytes = _read_key_bytes("SIGNING_PUBLIC_KEY_PATH")
    try:
        key = load_pem_public_key(key_bytes)
    except Exception as exc:  # pragma: no cover - defensive
        raise SigningKeyError(f"Failed to load signing public key: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise SigningKeyError("Signing public key must be an RSA key.")
    return key


def sign_payload(payload: bytes) -> str:
    """Sign a payload and return base64-encoded signature."""
    signature = get_private_key().sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("utf-8")


def verify_signature(payload: bytes, signature_b64: str) -> bool:
    """Verify a base64-encoded signature for a payload."""
    try:
        signature = base64.b64decode(signature_b64)
    except Exception:
        return False
    try:
        get_public_key().verify(
            signature,
            payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False

