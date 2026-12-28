import copy
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from sigact import (Ed25519Signer, Gateway, canonical, make_action,
                    make_approval, make_delegation, verify_log)
from sigact.envelope import VERSION, args_hash, sign_payload
from sigact.log import GENESIS, verify_entries

T0 = 1_800_000_000


class Base(unittest.TestCase):
    def setUp(self):
        self.now = T0
        self.principal, self.agent = Ed25519Signer(), Ed25519Signer()
        self.approver, self.approver2 = Ed25519Signer(), Ed25519Signer()
        self.gw = Gateway(
            trusted_principals=[self.principal.key_id],
            approvers=[self.approver.key_id, self.approver2.key_id],
            tools={"pay": lambda a: "paid", "read": lambda a: "data"},
            clock=lambda: self.now,
        )
        self.deleg = make_delegation(
            self.principal, self.agent.key_id,
            {"read": {}, "pay": {"max_amount": 1000, "step_up_above": 100}},
            now=T0)

    def act(self, tool, args, deleg=None, agent=None):
        return make_action(agent or self.agent, deleg or self.deleg, tool, args, now=self.now)


class TestGateway(Base):
    def test_allows_in_scope_action(self):
        d = self.gw.handle(self.act("read", {"path": "x"}))
        self.assertTrue(d.allowed)
        self.assertEqual(d.result, "data")

    def test_denies_out_of_scope_tool(self):
        self.assertFalse(self.gw.handle(self.act("email", {})).allowed)

    def test_denies_tampered_args(self):
        a = self.act("pay", {"amount": 50})
        a = copy.deepcopy(a)
        a["payload"]["args"]["amount"] = 900
        d = self.gw.handle(a)
        self.assertFalse(d.allowed)
        self.assertIn("signature", d.reason)

    def test_denies_replay(self):
        a = self.act("read", {})
        self.assertTrue(self.gw.handle(a).allowed)
        d = self.gw.handle(a)
        self.assertFalse(d.allowed)
        self.assertIn("replay", d.reason)

    def test_hard_limit_applies_even_with_approval(self):
        a = self.act("pay", {"amount": 5000})
        d = self.gw.handle(a, approvals=[make_approval(self.approver, a, now=self.now)])
        self.assertFalse(d.allowed)

    def test_step_up_needs_approval(self):
        a = self.act("pay", {"amount": 500})
        d = self.gw.handle(a)
        self.assertFalse(d.allowed)
        self.assertTrue(d.needs_approval)
        d = self.gw.handle(a, approvals=[make_approval(self.approver, a, now=self.now)])
        self.assertTrue(d.allowed)

    def test_approval_is_bound_to_one_action(self):
        a = self.act("pay", {"amount": 500})
        b = self.act("pay", {"amount": 500})
        d = self.gw.handle(b, approvals=[make_approval(self.approver, a, now=self.now)])
        self.assertFalse(d.allowed)

    def test_untrusted_approver_is_ignored(self):
        a = self.act("pay", {"amount": 500})
        d = self.gw.handle(a, approvals=[make_approval(Ed25519Signer(), a, now=self.now)])
        self.assertFalse(d.allowed)

    def test_two_approvals_required(self):
        self.gw.required_approvals = 2
        a = self.act("pay", {"amount": 500})
        one = make_approval(self.approver, a, now=self.now)
        two = make_approval(self.approver2, a, now=self.now)
        self.assertFalse(self.gw.handle(a, approvals=[one, one]).allowed)  # same person twice
        self.assertTrue(self.gw.handle(a, approvals=[one, two]).allowed)

    def test_untrusted_principal(self):
        rogue = make_delegation(Ed25519Signer(), self.agent.key_id, {"read": {}}, now=T0)
        self.assertFalse(self.gw.handle(self.act("read", {}, deleg=rogue)).allowed)

    def test_delegation_for_another_agent(self):
        other = Ed25519Signer()
        self.assertFalse(self.gw.handle(self.act("read", {}, agent=other)).allowed)

    def test_expired_delegation(self):
        self.now = T0 + 7200
        self.assertFalse(self.gw.handle(self.act("read", {})).allowed)

    def test_stale_action(self):
        a = self.act("read", {})
        self.now = T0 + 1000
        self.assertFalse(self.gw.handle(a).allowed)

    def test_missing_or_bad_amount(self):
        self.assertFalse(self.gw.handle(self.act("pay", {})).allowed)
        self.assertFalse(self.gw.handle(self.act("pay", {"amount": -5})).allowed)
        self.assertFalse(self.gw.handle(self.act("pay", {"amount": True})).allowed)

    def test_garbage_input_is_denied_not_crashed(self):
        for junk in (None, {}, {"payload": 1}, {"payload": {"agent": 5}}, "x", []):
            self.assertFalse(self.gw.handle(junk).allowed)

    def test_float_amount_rejected(self):
        with self.assertRaises(ValueError):
            self.act("pay", {"amount": 1.5})

    def test_signature_cannot_change_type(self):
        # an action signature must not verify as a delegation
        a = self.act("read", {})
        forged = {"payload": dict(a["payload"], type="delegation"), "sig": a["sig"]}
        self.assertFalse(self.gw.handle(forged).allowed)


class TestAuditLog(Base):
    def test_every_decision_is_logged(self):
        self.gw.handle(self.act("read", {}))
        self.gw.handle(self.act("email", {}))
        self.assertEqual([e["decision"] for e in self.gw.log.entries], ["allow", "deny"])
        self.assertTrue(verify_entries(self.gw.log.entries)[0])

    def test_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            gw = Gateway([self.principal.key_id], {"read": lambda a: 1},
                         log_path=path, clock=lambda: self.now)
            gw.handle(self.act("read", {}))
            gw.handle(self.act("email", {}))
            self.assertTrue(verify_log(path)[0])
            with open(path) as f:
                lines = [json.loads(l) for l in f]
            lines[1]["decision"] = "allow"
            with open(path, "w") as f:
                f.write("\n".join(json.dumps(l, sort_keys=True) for l in lines) + "\n")
            self.assertFalse(verify_log(path)[0])

    def test_deleting_an_entry_is_detected(self):
        for _ in range(3):
            self.gw.handle(self.act("email", {}))
        entries = list(self.gw.log.entries)
        del entries[1]
        self.assertFalse(verify_entries(entries)[0])


class TestSignedLogAndRevocation(Base):
    def make_gw(self, path=None):
        self.gkey = Ed25519Signer()
        return Gateway([self.principal.key_id], {"read": lambda a: 1},
                       log_path=path, log_signer=self.gkey, clock=lambda: self.now)

    def test_signed_log_verifies(self):
        gw = self.make_gw()
        gw.handle(self.act("read", {}))
        gw.handle(self.act("email", {}))
        self.assertTrue(verify_entries(gw.log.entries, self.gkey.key_id)[0])

    def test_rewritten_and_rechained_log_fails_signature(self):
        # An attacker without the gateway key recomputes the whole chain.
        import hashlib
        from sigact.log import GENESIS, _entry_hash
        gw = self.make_gw()
        gw.handle(self.act("email", {}))
        gw.handle(self.act("email", {}))
        entries = [dict(e) for e in gw.log.entries]
        prev = GENESIS
        entries[0]["decision"] = "allow"
        for e in entries:
            e["prev"] = prev
            e["hash"] = _entry_hash(e)
            prev = e["hash"]
        self.assertTrue(verify_entries(entries)[0])              # chain alone is fooled
        self.assertFalse(verify_entries(entries, self.gkey.key_id)[0])  # signature is not

    def test_unsigned_log_fails_when_key_required(self):
        self.gw.handle(self.act("read", {}))
        self.assertFalse(verify_entries(self.gw.log.entries, Ed25519Signer().key_id)[0])

    def test_revoked_delegation_is_denied(self):
        self.assertTrue(self.gw.handle(self.act("read", {})).allowed)
        self.gw.revoke(self.deleg["payload"]["id"])
        d = self.gw.handle(self.act("read", {}))
        self.assertFalse(d.allowed)
        self.assertIn("revoked", d.reason)


class TestHardening(Base):
    def test_self_signed_junk_is_denied_and_logged(self):
        k = Ed25519Signer()
        base = {"type": "action", "v": VERSION, "id": "x", "agent": k.key_id,
                "args": {}, "args_sha256": args_hash({})}
        for extra in ({}, {"ts": "x"}, {"ts": T0, "id": []}, {"ts": T0, "tool": []},
                      {"ts": T0, "delegation": {"payload": 5, "sig": "x"}}):
            n = len(self.gw.log.entries)
            d = self.gw.handle(sign_payload(k, {**base, **extra}))
            self.assertFalse(d.allowed)
            self.assertEqual(len(self.gw.log.entries), n + 1)

    def test_junk_approvals_do_not_crash(self):
        a = self.act("pay", {"amount": 500})
        d = self.gw.handle(a, approvals=[{"payload": {"approver": []}, "sig": "x"},
                                         {"payload": 5}, None, 5])
        self.assertFalse(d.allowed)
        self.assertTrue(d.needs_approval)

    def test_tampered_delegation_limits(self):
        d = copy.deepcopy(self.deleg)
        d["payload"]["tools"]["pay"]["max_amount"] = 10**9
        r = self.gw.handle(self.act("pay", {"amount": 5000}, deleg=d))
        self.assertFalse(r.allowed)
        self.assertIn("signature", r.reason)

    def test_concurrent_replay_executes_once(self):
        ran = []

        def slow(args):
            time.sleep(0.1)
            ran.append(1)
            return "ok"

        gw = Gateway([self.principal.key_id], {"read": slow}, clock=lambda: self.now)
        a = self.act("read", {})
        threads = [threading.Thread(target=gw.handle, args=(a,)) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(ran), 1)

    def test_tool_error_text_is_not_returned_or_logged(self):
        def boom(args):
            raise RuntimeError("key=sk_live_SECRET")
        gw = Gateway([self.principal.key_id], {"read": boom}, clock=lambda: self.now)
        d = gw.handle(self.act("read", {}))
        self.assertTrue(d.allowed)
        self.assertNotIn("SECRET", d.reason)
        self.assertNotIn("SECRET", json.dumps(gw.log.entries))

    def test_agent_cannot_approve_its_own_action(self):
        gw = Gateway([self.principal.key_id], {"pay": lambda a: "paid"},
                     approvers=[self.agent.key_id], clock=lambda: self.now)
        a = self.act("pay", {"amount": 500})
        d = gw.handle(a, approvals=[make_approval(self.agent, a, now=self.now)])
        self.assertFalse(d.allowed)

    def test_unexpected_args_are_rejected(self):
        deleg = make_delegation(self.principal, self.agent.key_id,
                                {"pay": {"max_amount": 1000, "args": ["amount", "to"]}}, now=T0)
        bad = self.act("pay", {"amount": 50, "value": 999999, "to": "x"}, deleg=deleg)
        self.assertFalse(self.gw.handle(bad).allowed)
        ok = self.act("pay", {"amount": 50, "to": "x"}, deleg=deleg)
        self.assertTrue(self.gw.handle(ok).allowed)

    def test_log_verifier_survives_garbage(self):
        self.assertFalse(verify_entries([1])[0])
        self.assertFalse(verify_entries([{"seq": 0, "prev": GENESIS, "hash": "x", "f": 1.5}])[0])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.jsonl")
            with open(path, "w") as f:
                f.write("not json\n")
            self.assertFalse(verify_log(path)[0])

    def test_cli_requires_the_gateway_key(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        gkey = Ed25519Signer()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            gw = Gateway([self.principal.key_id], {"read": lambda a: 1},
                         log_path=path, log_signer=gkey, clock=lambda: self.now)
            gw.handle(self.act("read", {}))
            run = lambda *args: subprocess.run([sys.executable, "-m", "sigact", "verify-log", *args],
                                               cwd=root, capture_output=True, text=True)
            self.assertEqual(run(path).returncode, 2)                      # no key: refused
            self.assertEqual(run(path, gkey.key_id).returncode, 0)         # right key: ok
            self.assertEqual(run(path, Ed25519Signer().key_id).returncode, 1)  # wrong key: fails


class TestCanonical(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        self.assertEqual(canonical({"a": 1, "b": 2}), canonical({"b": 2, "a": 1}))


if __name__ == "__main__":
    unittest.main()
