"""Append-only, hash-chained audit log (JSON lines), optionally signed by the gateway.

Each entry contains the previous entry's hash, so editing or deleting a middle
entry breaks the chain. If the gateway has a signing key, each entry is also
signed, so nobody without that key can rewrite history and re-chain it.

Limits: deleting entries from the *end* of the log is not detectable unless the
head hash is anchored somewhere the gateway operator cannot edit.
"""
import hashlib
import json
import os
import threading

from .crypto import b64u_encode, canonical, verify

GENESIS = "0" * 64


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body)).hexdigest()


def _sig_input(entry_hash: str) -> bytes:
    return b"sigact-v0.1:log\n" + entry_hash.encode("ascii")


def verify_entries(entries: list, gateway_key: str | None = None) -> tuple:
    try:
        return _verify_entries(entries, gateway_key)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        return False, f"malformed log: {type(exc).__name__}"


def _verify_entries(entries: list, gateway_key: str | None = None) -> tuple:
    """Check the chain. If `gateway_key` is given, every entry must also carry
    a valid signature from that key."""
    prev = GENESIS
    for i, entry in enumerate(entries):
        if entry.get("seq") != i:
            return False, f"entry {i}: sequence broken"
        if entry.get("prev") != prev:
            return False, f"entry {i}: chain broken"
        if entry.get("hash") != _entry_hash(entry):
            return False, f"entry {i}: hash mismatch (entry was modified)"
        if gateway_key is not None:
            sig = entry.get("sig")
            if not isinstance(sig, str) or not verify(gateway_key, _sig_input(entry["hash"]), sig):
                return False, f"entry {i}: missing or invalid gateway signature"
        prev = entry["hash"]
    signed = " and signed" if gateway_key else ""
    return True, f"{len(entries)} entries, chain intact{signed}"


def read_entries(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def verify_log(path: str, gateway_key: str | None = None) -> tuple:
    try:
        entries = read_entries(path)
    except ValueError as exc:
        return False, f"unreadable log: {exc}"
    return verify_entries(entries, gateway_key)


class AuditLog:
    def __init__(self, path: str | None = None, signer=None):
        self.path = path
        self.signer = signer
        self.entries: list = []
        self._lock = threading.Lock()
        if path and os.path.exists(path):
            self.entries = read_entries(path)
            ok, msg = verify_entries(self.entries, signer.key_id if signer else None)
            if not ok:
                raise ValueError(f"existing audit log failed verification: {msg}")

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, record: dict) -> dict:
        with self._lock:
            entry = {"seq": len(self.entries), "prev": self.head, **record}
            entry["hash"] = _entry_hash(entry)
            if self.signer:
                entry["sig"] = b64u_encode(self.signer.sign(_sig_input(entry["hash"])))
            self.entries.append(entry)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry
