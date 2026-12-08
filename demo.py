"""An agent tries to move money. Watch what the gateway lets through.

Run:  python demo.py
"""
import copy
import json
import os

from sigact import (Ed25519Signer, Gateway, make_action, make_approval,
                    make_delegation, verify_log)

LOG = "demo_audit.jsonl"
if os.path.exists(LOG):
    os.remove(LOG)

# Three parties, three keys. The agent holds none of the tool credentials.
treasury = Ed25519Signer()   # the human or system that owns the authority
agent = Ed25519Signer()      # the AI agent
approver = Ed25519Signer()   # a second person who can approve big payments
stranger = Ed25519Signer()   # someone nobody trusts
gateway_key = Ed25519Signer()  # the gateway signs every audit log entry

SECRET_API_KEY = "sk_live_never_shown_to_the_agent"


def send_payment(args):
    # In real life this would call a payment API using SECRET_API_KEY.
    return f"sent {args['amount']} to {args['to']}"


def read_file(args):
    return f"contents of {args['path']}"


gateway = Gateway(
    trusted_principals=[treasury.key_id],
    approvers=[approver.key_id],
    tools={"payments.send": send_payment, "files.read": read_file},
    log_path=LOG,
    log_signer=gateway_key,
)

# The treasury lets the agent read files and pay up to 1000.00, but anything
# above 100.00 needs a second signature. Amounts are in minor units (cents).
delegation = make_delegation(treasury, agent.key_id, {
    "files.read": {},
    "payments.send": {"max_amount": 100_000, "step_up_above": 10_000},
})


def show(label, decision):
    verdict = "ALLOW" if decision.allowed else "DENY "
    print(f"{verdict}  {label}\n       -> {decision.reason}")
    if decision.result:
        print(f"       -> result: {decision.result}")
    print()


print("\n== Signed Agent Actions: reference gateway demo ==\n")

show("read a file", gateway.handle(
    make_action(agent, delegation, "files.read", {"path": "report.txt"})))

paid = make_action(agent, delegation, "payments.send", {"amount": 2_500, "to": "acct_123"})
show("pay 25.00 (under the step-up line)", gateway.handle(paid))

show("replay the same payment", gateway.handle(paid))

big = make_action(agent, delegation, "payments.send", {"amount": 40_000, "to": "acct_123"})
show("pay 400.00 without approval", gateway.handle(big))
show("pay 400.00 with approver signature",
     gateway.handle(big, approvals=[make_approval(approver, big)]))

huge = make_action(agent, delegation, "payments.send", {"amount": 500_000, "to": "acct_123"})
show("pay 5,000.00 (over the hard limit, even with approval)",
     gateway.handle(huge, approvals=[make_approval(approver, huge)]))

show("send an email (not in the delegation)", gateway.handle(
    make_action(agent, delegation, "email.send", {"to": "x@example.com"})))

forged = copy.deepcopy(
    make_action(agent, delegation, "payments.send", {"amount": 100, "to": "acct_123"}))
forged["payload"]["args"]["amount"] = 90_000
show("edit the amount after signing", gateway.handle(forged))

rogue = make_delegation(stranger, agent.key_id, {"payments.send": {}})
show("use a delegation from an untrusted issuer", gateway.handle(
    make_action(agent, rogue, "payments.send", {"amount": 1, "to": "acct_999"})))

gateway.revoke(delegation["payload"]["id"])
show("read a file after the delegation is revoked", gateway.handle(
    make_action(agent, delegation, "files.read", {"path": "report.txt"})))

ok, message = verify_log(LOG, gateway_key.key_id)
print(f"Audit log: {message}")

# Now tamper with history: quietly turn the first denial into an allow.
with open(LOG, encoding="utf-8") as f:
    lines = [json.loads(line) for line in f]
for line in lines:
    if line["decision"] == "deny":
        line["decision"] = "allow"
        break
with open(LOG, "w", encoding="utf-8") as f:
    f.write("\n".join(json.dumps(line, sort_keys=True) for line in lines) + "\n")

ok, message = verify_log(LOG, gateway_key.key_id)
print(f"After editing one entry: {message}\n")
