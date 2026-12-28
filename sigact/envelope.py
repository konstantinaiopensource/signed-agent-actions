"""The three signed objects in the spec: delegation, action, approval."""
import hashlib
import time
import uuid

from .crypto import Signer, b64u_encode, canonical, verify

VERSION = "0.1"


class SpecError(Exception):
    """An object is malformed, wrongly typed, or its signature does not verify."""


def signing_input(payload: dict) -> bytes:
    # The type is part of what is signed, so a signature on one kind of object
    # can never be replayed as another kind.
    return b"sigact-v" + VERSION.encode() + b":" + payload["type"].encode() + b"\n" + canonical(payload)


def sign_payload(signer: Signer, payload: dict) -> dict:
    return {"payload": payload, "sig": b64u_encode(signer.sign(signing_input(payload)))}


def verify_signed(signed, signer_id: str, expected_type: str) -> dict:
    """Return the payload if `signed` is a valid `expected_type` signed by `signer_id`."""
    if not isinstance(signed, dict):
        raise SpecError("malformed object")
    payload, sig = signed.get("payload"), signed.get("sig")
    if not isinstance(payload, dict) or not isinstance(sig, str):
        raise SpecError("malformed object")
    if payload.get("type") != expected_type:
        raise SpecError(f"expected {expected_type}, got {payload.get('type')!r}")
    if payload.get("v") != VERSION:
        raise SpecError("unsupported version")
    try:
        ok = verify(signer_id, signing_input(payload), sig)
    except ValueError as exc:  # non-canonical content, e.g. floats
        raise SpecError(str(exc)) from exc
    if not ok:
        raise SpecError("bad signature")
    return payload


def args_hash(args: dict) -> str:
    return hashlib.sha256(canonical(args)).hexdigest()


def _now(now):
    return int(time.time() if now is None else now)


def make_delegation(principal: Signer, agent_id: str, tools: dict,
                    ttl_seconds: int = 3600, now=None) -> dict:
    """The principal (a human or a system) grants an agent scoped, expiring authority.

    `tools` maps a tool name to its limits, e.g.
      {"files.read": {}, "payments.send": {"max_amount": 100000, "step_up_above": 10000}}
    """
    t = _now(now)
    return sign_payload(principal, {
        "type": "delegation", "v": VERSION, "id": str(uuid.uuid4()),
        "principal": principal.key_id, "agent": agent_id, "tools": tools,
        "not_before": t, "expires": t + ttl_seconds,
    })


def make_action(agent: Signer, delegation: dict, tool: str, args: dict, now=None) -> dict:
    """The agent asks to do one thing, and carries the proof it was allowed to ask."""
    return sign_payload(agent, {
        "type": "action", "v": VERSION, "id": str(uuid.uuid4()), "ts": _now(now),
        "agent": agent.key_id, "delegation": delegation,
        "tool": tool, "args": args, "args_sha256": args_hash(args),
    })


def action_digest(action_signed: dict) -> str:
    return hashlib.sha256(signing_input(action_signed["payload"])).hexdigest()


def make_approval(approver: Signer, action_signed: dict, now=None) -> dict:
    """A second party signs off on one specific action (not on the agent in general)."""
    return sign_payload(approver, {
        "type": "approval", "v": VERSION,
        "action_id": action_signed["payload"]["id"],
        "action_sha256": action_digest(action_signed),
        "approver": approver.key_id, "ts": _now(now),
    })
