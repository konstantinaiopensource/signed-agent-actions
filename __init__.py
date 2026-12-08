"""Reference implementation of Signed Agent Actions (draft v0.1)."""
from .crypto import Ed25519Signer, Signer, canonical
from .envelope import SpecError, make_action, make_approval, make_delegation, verify_signed
from .gateway import Decision, Gateway
from .log import verify_log

__version__ = "0.1.0"
__all__ = [
    "Ed25519Signer", "Signer", "canonical", "SpecError", "make_action",
    "make_approval", "make_delegation", "verify_signed", "Decision", "Gateway", "verify_log",
]
