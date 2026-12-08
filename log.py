"""Append-only, hash-chained audit log (JSON lines).

Tamper-evident, not tamper-proof: anyone who can rewrite the whole file can
rewrite the whole chain. In production, anchor the head hash somewhere the
gateway operator cannot edit (a separate system, a signed checkpoint, a ledger).
"""
import hashlib
import json
import os

from .crypto import canonical

GENESIS = "0" * 64


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def verify_entries(entries: list) -> tuple:
    prev = GENESIS
    for i, entry in enumerate(entries):
        if entry.get("seq") != i:
            return False, f"entry {i}: sequence broken"
        if entry.get("prev") != prev:
            return False, f"entry {i}: chain broken"
        if entry.get("hash") != _entry_hash(entry):
            return False, f"entry {i}: hash mismatch (entry was modified)"
        prev = entry["hash"]
    return True, f"{len(entries)} entries, chain intact"


def read_entries(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def verify_log(path: str) -> tuple:
    return verify_entries(read_entries(path))


class AuditLog:
    def __init__(self, path: str | None = None):
        self.path = path
        self.entries: list = []
        if path and os.path.exists(path):
            self.entries = read_entries(path)
            ok, msg = verify_entries(self.entries)
            if not ok:
                raise ValueError(f"existing audit log failed verification: {msg}")

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, record: dict) -> dict:
        entry = {"seq": len(self.entries), "prev": self.head, **record}
        entry["hash"] = _entry_hash(entry)
        self.entries.append(entry)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry
