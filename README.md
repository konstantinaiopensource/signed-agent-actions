# Signed Agent Actions

An open spec and a small reference gateway for proving what an AI agent was allowed to do.

Agents can act. Proving what they were allowed to do is still the weak point. This repo is a small, readable reference for one answer: signed delegations, signed actions, signed approvals, and a gateway that checks all of them before anything runs. Other projects work on the same problem (see [Related work](#related-work)).

**Status: draft v0.1. Reference code, not production code.** Looking for reviewers and design partners.

## Try it in 30 seconds

```bash
git clone https://github.com/konstantinaiopensource/signed-agent-actions
cd signed-agent-actions
pip install cryptography
python demo.py
```

An agent tries to read a file, make payments, replay a payment, edit an amount after signing, and use a forged delegation. You see what gets through and what doesn't. Then the demo edits one line of a copy of the audit log and shows the chain break. Abridged output:

```
ALLOW  pay 25.00 (under the step-up line)
DENY   replay the same payment
DENY   pay 400.00 without approval
ALLOW  pay 400.00 with approver signature
DENY   pay 5,000.00 (over the hard limit, even with approval)
DENY   pay 400.00 with one of two required approvals
ALLOW  pay 400.00 with both approvals
DENY   edit the amount after signing
DENY   use a delegation from an untrusted issuer
DENY   read a file after the delegation is revoked
```

## How it works

```mermaid
sequenceDiagram
    participant P as Principal
    participant A as Agent
    participant V as Approver
    participant G as Gateway
    participant T as Tool
    P->>A: signed delegation (tools, limits, expiry)
    A->>G: signed action + delegation
    opt amount above the step-up line
        V->>G: signed approval for this one action
    end
    G->>G: verify everything, check limits
    G->>T: run the call (the gateway holds the credential)
    G->>G: append the decision to the signed audit log
    G-->>A: result, or a denial
```

1. A **principal** (a person or a system) signs a **delegation**: this agent may use these tools, up to these limits, until this time.
2. The **agent** signs an **action** for each thing it wants to do and attaches the delegation.
3. For large actions, an **approver** signs an **approval** for that one action.
4. The **gateway** verifies everything, runs the tool, and writes every decision, allow or deny, to a hash-chained **audit log**. Give the gateway a log key and it signs every entry (the demo does).

If you deploy the gateway on its own host, the agent never holds the tool credentials. That is a deployment property. The demo runs everything in one process and does not enforce it.

Full details are in [SPEC.md](SPEC.md). What it defends against, and what it doesn't, is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Design choices

- **Signer-agnostic by design.** The gateway only handles public keys and talks to a small `Signer` interface. The only implementation here is `Ed25519Signer`, a local key for demos. An HSM, KMS or MPC signer would implement the same interface. None is included.
- **Meant to wrap MCP and A2A calls.** It doesn't replace those protocols. There are no MCP or A2A adapters in this repo yet.
- **Boring on purpose.** Ed25519, JSON, SHA-256. No floats, so canonicalization stays simple.
- **Small enough to read.** The whole implementation is a few hundred lines.

## Related work

This space is active, and you should look at what else exists before adopting anything here.

- **[Signet](https://github.com/Prismer-AI/signet)** (Prismer AI): signed, hash-chained receipts for agent tool calls, with delegation chains, signed policy decisions, revocation, and verification at the MCP server before execution. It covers more ground than this repo does today.
- **[Agent Receipts](https://github.com/agent-receipts)**: an open protocol with SDKs (Go, TypeScript, Python) and an MCP proxy for signed audit trails of agent actions.
- **[draft-farley-acta-signed-receipts](https://datatracker.ietf.org/doc/draft-farley-acta-signed-receipts/)** (IETF individual draft): a signed decision receipt format for machine-to-machine access control, aimed at MCP.
- **[sigstore-a2a](https://github.com/sigstore/sigstore-a2a)**: keyless signing of A2A Agent Cards, tied to CI identity.

I read these projects quickly. If anything above misstates one of them, open an issue or a PR and I'll fix it.

## What this is, and isn't

**It is** a reference for one pattern: a gateway that holds the tool credentials, checks a signed delegation, runs the call itself, and records the decision.

- Approvals are bound to one specific action and can require several distinct approvers. An agent can't approve its own action.
- Keys sit behind a small `Signer` interface.
- It is small enough to read in an afternoon.

**It is not**
- a competing receipt format. It isn't meant to replace any project above.
- production software. No independent review, state lives in memory, see Known gaps.
- a complete policy engine. It checks amounts and an optional argument allowlist, nothing more.

**Where it goes next:** v0.2 moves this to a profile on existing signed-receipt formats (HTTP message signatures, JWS/COSE, verifiable credentials) instead of a new envelope. If you'd pick a different base, tell me.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

To check an audit log yourself you need the gateway's key id (the demo prints it):

```bash
python -m sigact verify-log <audit.jsonl> <gateway-key-id>
```

The key is required. A hash chain alone can be rewritten and re-chained by anyone who can edit the file. The signature is what stops that. The demo also writes `demo_audit.tampered.jsonl`, which fails on purpose.

## Known gaps (v0.1)

Be skeptical. Here is what is missing:

- **No audience binding.** An action and its delegation aren't tied to one gateway. Two gateways that trust the same principal will both accept the same action inside the 300 second window.
- **Limits are per action, not cumulative.** If an agent splits a payment into many pieces that are each under the step-up line, the gateway doesn't add them up and never asks for approval. Budgets across a task or time window are the next thing to add.
- **State lives in one process's memory.** Replay protection and revocation reset on restart and aren't shared across gateway processes. Revocation is a local call (`gateway.revoke(id)`). No revocation lists. Keep delegation lifetimes short.
- **Log signing is optional in the library.** Without `log_signer` the log only catches accidental edits. Deleting entries from the *end* of the log is not detectable unless you anchor the head hash somewhere the operator can't edit.
- **Policy is thin.** Amount limits and an optional argument-name allowlist. No destination allowlists, no rate limits. Without the allowlist, extra arguments reach the tool.
- No sub-delegation (agent to agent).
- The envelope format is its own, not aligned with other signed-receipt formats yet.
- Canonicalization is simplified (not RFC 8785). The exact differences are in [THREAT_MODEL.md](THREAT_MODEL.md).
- No key management or rotation. Trusted principals and approvers are static lists.
- No independent security review.

Pull requests and issues on any of these are welcome.

## Contributing

The most useful things right now:

1. Tell me what's wrong or unclear in [SPEC.md](SPEC.md) or [THREAT_MODEL.md](THREAT_MODEL.md). Open an issue.
2. Tell me what your security team would need before approving an agent that touches money or sensitive data.
3. Try to break the gateway. If you find a bypass, **report it privately** (see [SECURITY.md](SECURITY.md)), not as a public issue.

## License

MIT. See [LICENSE](LICENSE).

Written up at [writing.konstantin.ai](https://writing.konstantin.ai).
