# Security

This is draft v0.1 reference code. It has had no independent security review. Don't use it in production.

## Reporting a vulnerability

Please don't open a public issue for a vulnerability.

Report it privately:
- GitHub: Security tab, "Report a vulnerability"
- Email: security@YOURDOMAIN

I'll reply within 48 hours. I'll tell you if I can reproduce it and when I expect a fix. If you want credit, I'll credit you in the release notes. If you want to publish, I ask for 90 days to fix first, and I'm open to less if the fix ships sooner.

## In scope

- Bypassing signature, delegation, approval, or limit checks
- Replay of an action, approval, or delegation
- Altering an action after signing
- Breaking audit log integrity
- Canonicalization or parsing tricks that change what gets verified versus what gets run

## Out of scope

- Items already listed under "Known gaps" in the README
- The demo's local key handling (Ed25519Signer is for demos)
- Denial of service against the demo

THREAT_MODEL.md (first draft from the README only; check every line against the code)

# Threat model (draft v0.1)

## What this protects
An agent can only run an action if a principal delegated it, an approver signed it where required, and the gateway checked it. Every decision is logged in a way that tampering can be detected.

## Assets
- Tool credentials (held by the gateway only)
- Principal, approver and gateway signing keys
- The audit log
- Delegation and approval integrity

## Actors
- Principal: signs delegations. Trusted for its own scope.
- Agent: untrusted. May be buggy, prompt-injected or malicious.
- Approver: trusted for approvals it signs.
- Gateway operator: trusted to run the gateway honestly. See "What the log proves".
- Tool: executes only what the gateway sends.

## Trust assumptions
- Gateway process and host are not compromised.
- Principal, approver and gateway private keys are not leaked.
- The gateway's list of trusted issuers is configured correctly. [describe how]
- Clocks are roughly in sync (delegation expiry).

## Threats and what the code does
| Threat | Mitigation | Status |
|---|---|---|
| Agent edits action after signing | Signature over the canonical action | [verify: tested] |
| Replay of an action | Nonce/ID tracking | In memory only, resets on restart |
| Forged delegation | Issuer must be on the trusted list | [verify: tested] |
| Agent exceeds limits | Per-action amount limit and hard limit | Per action only, no cumulative budget |
| Approval reused for another action | Approval bound to one action | [verify: tested] |
| Agent steals tool credentials | Gateway holds them, agent never sees them | True only if gateway is a separate process |
| Audit log rewrite | Hash chain plus gateway signature | Tail truncation not detectable |
| Action sent to the wrong gateway | Audience binding | [verify: exists or gap] |
| Ambiguous parsing (duplicate keys, number forms, Unicode) | Simplified canonicalization | Not RFC 8785, describe exactly what differs |

## What the log proves
The log is signed by the gateway. It proves what the gateway says it decided, not that the gateway told the truth. Anchoring the head hash outside the operator's control is how you close that, and it isn't done.

## Out of scope for v0.1
Cumulative budgets, revocation distribution, sub-delegation, key rotation and compromise recovery, side channels, a compromised gateway host.
