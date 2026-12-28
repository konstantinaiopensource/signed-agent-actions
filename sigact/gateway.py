"""Reference gateway: sits between agents and tools.

For every action it checks, in order: signature, integrity, freshness, replay,
delegation (trusted issuer, right agent, time window), scope, limits, and
step-up approval. Then it runs the tool and writes the decision, allow or deny,
to the audit log. The gateway holds the tool credentials. Run it where the agent can't reach them.
"""
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from .envelope import SpecError, action_digest, args_hash, verify_signed
from .log import AuditLog


@dataclass
class Decision:
    allowed: bool
    reason: str
    action_id: str | None = None
    result: Any = None
    needs_approval: bool = False


class Denied(Exception):
    def __init__(self, reason: str, needs_approval: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.needs_approval = needs_approval


class Gateway:
    def __init__(self, trusted_principals, tools: dict[str, Callable[[dict], Any]],
                 approvers=(), required_approvals: int = 1, log_path: str | None = None,
                 log_signer=None, clock: Callable[[], float] = time.time, max_skew: int = 300):
        self.trusted_principals = set(trusted_principals)
        self.tools = tools
        self.approvers = set(approvers)
        self.required_approvals = required_approvals
        self.log = AuditLog(log_path, signer=log_signer)
        self.clock = clock
        self.max_skew = max_skew
        self._executed: set[str] = set()
        self._revoked: set[str] = set()
        self._lock = threading.Lock()

    # -- public ---------------------------------------------------------
    def revoke(self, delegation_id: str) -> None:
        """Stop honoring a delegation immediately. In-memory only in v0.1."""
        self._revoked.add(delegation_id)

    def handle(self, signed_action: dict, approvals=()) -> Decision:
        try:
            with self._lock:
                payload = self._evaluate(signed_action, approvals)
                # Reserve the id before running the tool, so two concurrent
                # calls with the same action cannot both execute.
                self._executed.add(payload["id"])
        except Denied as d:
            return self._record(signed_action, False, d.reason, d.needs_approval)
        except SpecError as e:
            return self._record(signed_action, False, f"invalid: {e}")
        except Exception:
            # Signed but malformed input is a deny, never a crash, and it is logged.
            return self._record(signed_action, False, "invalid: malformed input")

        try:
            result = self.tools[payload["tool"]](payload["args"])
        except Exception as e:
            # The decision to allow stands. Don't echo the exception text: it
            # can contain credentials or internals, and the caller is the agent.
            return self._record(signed_action, True, f"allowed, tool error ({type(e).__name__})")
        decision = self._record(signed_action, True, "allowed")
        decision.result = result
        return decision

    # -- checks ---------------------------------------------------------
    def _evaluate(self, signed_action, approvals) -> dict:
        if not isinstance(signed_action, dict) or not isinstance(signed_action.get("payload"), dict):
            raise Denied("malformed action")
        agent_id = signed_action["payload"].get("agent")
        if not isinstance(agent_id, str):
            raise Denied("malformed action")

        action = verify_signed(signed_action, agent_id, "action")
        now = self.clock()

        # The agent signs its own payload, so its shape is untrusted until checked.
        if not (isinstance(action.get("id"), str) and isinstance(action.get("tool"), str)
                and isinstance(action.get("ts"), int) and not isinstance(action["ts"], bool)):
            raise Denied("malformed action")

        if not isinstance(action.get("args"), dict) or action.get("args_sha256") != args_hash(action["args"]):
            raise Denied("arguments do not match their hash")
        if abs(now - action["ts"]) > self.max_skew:
            raise Denied("stale or future-dated action")
        if action["id"] in self._executed:
            raise Denied("replay: action already executed")

        delegation = self._check_delegation(action, agent_id, now)

        tool = action["tool"]
        if tool not in delegation["tools"]:
            raise Denied(f"tool {tool!r} is outside the delegated scope")
        if tool not in self.tools:
            raise Denied(f"tool {tool!r} is not available on this gateway")

        limits = delegation["tools"][tool]
        if not isinstance(limits, dict):
            raise Denied("malformed delegation limits")
        allowed_args = limits.get("args")
        if allowed_args is not None and set(action["args"]) - set(allowed_args):
            raise Denied("unexpected arguments for this tool")
        if "max_amount" in limits or "step_up_above" in limits:
            amount = action["args"].get("amount")
            if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
                raise Denied("amount missing or not a non-negative integer")
            if "max_amount" in limits and amount > limits["max_amount"]:
                raise Denied(f"amount {amount} exceeds the hard limit {limits['max_amount']}")
            if "step_up_above" in limits and amount > limits["step_up_above"]:
                self._check_approvals(signed_action, action, approvals)
        return action

    def _check_delegation(self, action, agent_id, now) -> dict:
        signed = action.get("delegation")
        principal = signed.get("payload", {}).get("principal") if isinstance(signed, dict) else None
        if not isinstance(principal, str):
            raise Denied("missing delegation")
        delegation = verify_signed(signed, principal, "delegation")
        if principal not in self.trusted_principals:
            raise Denied("delegation issued by an untrusted principal")
        if delegation["id"] in self._revoked:
            raise Denied("delegation has been revoked")
        if delegation["agent"] != agent_id:
            raise Denied("delegation was issued to a different agent")
        if not (delegation["not_before"] <= now < delegation["expires"]):
            raise Denied("delegation is not valid at this time")
        return delegation

    def _check_approvals(self, signed_action, action, approvals) -> None:
        digest = action_digest(signed_action)
        good = set()
        for signed in approvals:
            body = signed.get("payload") if isinstance(signed, dict) else None
            approver = body.get("approver") if isinstance(body, dict) else None
            # An agent can never approve its own action.
            if not isinstance(approver, str) or approver not in self.approvers or approver == action["agent"]:
                continue
            try:
                p = verify_signed(signed, approver, "approval")
            except SpecError:
                continue
            if p.get("action_id") == action["id"] and p.get("action_sha256") == digest:
                good.add(approver)
        if len(good) < self.required_approvals:
            raise Denied(
                f"approval required: {len(good)} of {self.required_approvals} valid approvals",
                needs_approval=True,
            )

    # -- audit ----------------------------------------------------------
    def _record(self, signed_action, allowed, reason, needs_approval=False) -> Decision:
        p = signed_action.get("payload", {}) if isinstance(signed_action, dict) else {}
        p = p if isinstance(p, dict) else {}
        aid = p.get("id") if isinstance(p.get("id"), str) else None
        self.log.append({
            "ts": int(self.clock()),
            "action_id": aid,
            "agent": p.get("agent") if isinstance(p.get("agent"), str) else None,
            "tool": p.get("tool") if isinstance(p.get("tool"), str) else None,
            "args_sha256": p.get("args_sha256") if isinstance(p.get("args_sha256"), str) else None,
            "decision": "allow" if allowed else "deny",
            "reason": reason,
        })
        return Decision(allowed, reason, aid, needs_approval=needs_approval)
