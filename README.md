# Signed Agent Actions

An open spec and a small reference gateway for proving what an AI agent was allowed to do.

Agents can act. Right now, nobody can prove they were allowed to. This repo is the minimum fix: signed delegations, signed actions, signed approvals, and a gateway that checks all of them before anything runs.

**Status: draft v0.1. Reference code, not production code.** Looking for reviewers and design partners.

## Try it in 30 seconds

```bash
pip install cryptography
python demo.py
```

An agent tries to read a file, make payments, replay a payment, edit an amount after signing, and use a forged delegation. You see what gets through and what doesn't. Then the demo edits one line of the audit log and shows the chain break.

```
ALLOW  pay 25.00 (under the step-up line)
DENY   replay the same payment
DENY   pay 400.00 without approval
ALLOW  pay 400.00 with approver signature
DENY   pay 5,000.00 (over the hard limit, even with approval)
DENY   edit the amount after signing
DENY   use a delegation from an untrusted issuer
DENY   read a file after the delegation is revoked
```

## How it works

1. A **principal** (a person or a system) signs a **delegation**: this agent may use these tools, up to these limits, until this time.
2. The **agent** signs an **action** for each thing it wants to do and attaches the delegation.
3. For large actions, an **approver** signs an **approval** for that one action.
4. The **gateway** verifies everything, runs the tool, and writes every decision, allow or deny, to a hash-chained **audit log** that the gateway signs. Tool credentials stay in the gateway. The agent never sees them.

Full details are in [SPEC.md](SPEC.md).

## Design choices

- **Signer-agnostic.** The gateway only handles public keys. Private keys can live in an HSM, a cloud KMS, or MPC. `Ed25519Signer` is a local key for demos.
- **Sits on top of MCP and A2A.** It wraps calls, it doesn't replace protocols.
- **Boring on purpose.** Ed25519, JSON, SHA-256. No floats, so canonicalization stays simple.
- **Small enough to read.** The whole implementation is a few hundred lines.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

To check an audit log yourself: `python -m sigact verify-log <file>`. The demo's own log fails this check on purpose, because the last step of the demo edits one entry to show the chain breaking.

## Known gaps (v0.1)

Be skeptical. Here is what is missing:

- **Limits are per action, not cumulative.** If an agent chains many tools or many payments that are each within limits, the gateway doesn't yet track the total. Budgets across a whole task or time window are the next thing to add.
- Revocation is a local call on one gateway (`gateway.revoke(id)`) and resets on restart. No revocation lists, no distribution across gateways. Keep delegation lifetimes short.
- No sub-delegation (agent to agent).
- Every audit entry is hash-chained and signed by the gateway, so rewriting history needs the gateway key. But deleting entries from the *end* of the log is not detectable unless you anchor the head hash somewhere the operator can't edit.
- Replay protection is in memory and resets on restart. A real gateway needs persistent state.
- Canonicalization is simplified (not full RFC 8785).
- No formal threat model, no independent security review.
- Only checks `amount` limits. Other policy (allowlists on arguments, rate limits) is not here yet.

Pull requests and issues on any of these are welcome.

## Contributing

Open an issue. The most useful things right now:

1. Tell me what's wrong or unclear in [SPEC.md](SPEC.md).
2. Tell me what your security team would need before approving an agent that touches money or sensitive data.
3. Try to break the gateway. If you find a bypass, that's a good issue.

## License

MIT. See [LICENSE](LICENSE).

Written up at [writing.konstantin.ai](https://writing.konstantin.ai).
