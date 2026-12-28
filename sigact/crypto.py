"""Keys, signatures and canonical JSON.

The gateway never touches private keys. It only needs a `Signer` for things it
signs itself, and public key ids for everything it verifies. A Signer can be
backed by a local key (below), an HSM, a cloud KMS, or MPC. Swap it in without
changing anything else.
"""
import base64
import json
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _check_canonical(obj) -> None:
    if isinstance(obj, float):
        raise ValueError("floats are not allowed; use integers (e.g. minor units)")
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValueError("object keys must be strings")
            _check_canonical(value)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            _check_canonical(value)


def canonical(obj) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8, no floats.

    Simplified on purpose (not full RFC 8785). Disallowing floats removes the
    hardest part of canonicalization. Amounts are integers in minor units.
    """
    _check_canonical(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


class Signer(Protocol):
    key_id: str

    def sign(self, message: bytes) -> bytes: ...


class Ed25519Signer:
    """Local in-memory Ed25519 key. Fine for demos and tests, not for production."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self._key = private_key or Ed25519PrivateKey.generate()
        raw = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = b64u_encode(raw)

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


def verify(key_id: str, message: bytes, signature: str) -> bool:
    try:
        public = Ed25519PublicKey.from_public_bytes(b64u_decode(key_id))
        public.verify(b64u_decode(signature), message)
        return True
    except (InvalidSignature, ValueError):
        return False
