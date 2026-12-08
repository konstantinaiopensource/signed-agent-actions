# Signed Agent Actions

An open spec and a small reference gateway for proving what an AI agent was allowed to do.

Agents can act. Proving what they were allowed to do is still the weak point. This repo is a small, readable reference for one answer: signed delegations, signed actions, signed approvals, and a gateway that checks all of them before anything runs. Other projects work on the same problem (see [Related work](#related-work)).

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

## Related work

This space is active, and you should look at what else exists before adopting anything here.

- **[Signet](https://github.com/Prismer-AI/signet)** (Prismer AI): signed, hash-chained receipts for agent tool calls, with delegation chains, signed policy decisions, revocation, and verification at the MCP server before execution. It covers more ground than this repo does today.
- **[Agent Receipts](https://github.com/agent-receipts)**: an open protocol with SDKs (Go, TypeScript, Python) and an MCP proxy for signed audit trails of agent actions.
- **[draft-farley-acta-signed-receipts](https://datatracker.ietf.org/doc/draft-farley-acta-signed-receipts/)** (IETF individual draft): a signed decision receipt format for machine-to-machine access control, aimed at MCP.
- **[sigstore-a2a](https://github.com/sigstore/sigstore-a2a)**: keyless signing of A2A Agent Cards, tied to CI identity.

What this repo is, and isn't:

- It is a reference for one pattern: a gateway that holds the tool credentials, checks a signed delegation, runs the call itself, and records the decision. The agent never sees the credential.
- Approvals are bound to one specific action and can require several distinct approvers.
- Keys sit behind a small `Signer` interface so they can live in an HSM, a cloud KMS, or MPC. The demo uses a local key.
- It is small enough to read in an afternoon.
- It is **not** a competing receipt format, and it isn't meant to replace any of the projects above. Aligning the envelope with existing formats is an open goal. If you think it should be, open an issue.

I read these projects quickly. If anything above misstates one of them, open an issue or a PR and I'll fix it.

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
- The envelope format is its own. It is not yet aligned with other signed-receipt formats (see Related work).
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
