# Signed Agent Actions: draft v0.1

Status: draft, looking for review. Open an issue with anything that is wrong, missing, or ambiguous.

## The problem

An AI agent calls a tool, moves money, or sends a message. Later someone asks: who was this agent, who gave it that authority, what were the limits, and did anyone approve it? Today the answer is a log the operator wrote about themselves. This spec defines a small set of signed objects so that answer can be verified by anyone, without trusting the operator.

## Principles

1. **Proof, not promises.** Every claim in the chain is signed by the party making it.
2. **Narrow by default.** Authority is scoped to named tools, limited, and expires.
3. **Signer-agnostic.** Keys can live in a local file, an HSM, a cloud KMS, or MPC. The spec only sees public keys and signatures.
4. **Sits on top of existing protocols.** Envelopes wrap MCP, A2A, or plain API calls. They do not replace them.

## Encoding

- JSON, canonicalized: keys sorted, no whitespace, UTF-8.
- No floating point numbers. Amounts are integers in minor units. Integers SHOULD stay within +/- 2^53.
- Parsers MUST reject duplicate object keys.
- Canonicalization is simplified, not RFC 8785. See [THREAT_MODEL.md](THREAT_MODEL.md) for exactly what differs.
- Keys and signatures: Ed25519, base64url without padding. A key id is the base64url public key.
- A signed object is `{"payload": {...}, "sig": "<signature>"}`.
- Signing input: `"sigact-v0.1:" + payload.type + "\n" + canonical(payload)`. The type is signed so a signature on one object type cannot be reused as another.

## Objects

### Delegation (signed by the principal)

Grants an agent scoped, expiring authority.

| field | meaning |
|---|---|
| `type` | `"delegation"` |
| `v` | `"0.1"` |
| `id` | unique id |
| `principal` | key id of the issuer (a human or a system) |
| `agent` | key id of the agent receiving authority |
| `tools` | map of tool name to limits. `max_amount`: hard cap. `step_up_above`: needs approval above this amount. `args`: optional list of the only argument names the tool may receive |
| `not_before`, `expires` | validity window, unix seconds |

### Action (signed by the agent)

One requested operation, carrying the delegation that authorizes it.

| field | meaning |
|---|---|
| `type` | `"action"` |
| `id` | unique id (used for replay protection) |
| `ts` | unix seconds |
| `agent` | key id of the agent |
| `delegation` | the signed delegation, embedded |
| `tool`, `args` | what the agent wants to do |
| `args_sha256` | SHA-256 of `canonical(args)` |

### Approval (signed by an approver)

A second party signs off on one specific action. Binds to the action id and the digest of the signed action, so it cannot be reused on another action.

| field | meaning |
|---|---|
| `type` | `"approval"` |
| `action_id`, `action_sha256` | which action, exactly |
| `approver` | key id of the approver |
| `ts` | unix seconds |

## Verifier rules

A gateway MUST deny the action unless all of these hold:

1. The action signature verifies against `agent`.
2. `args_sha256` matches `args`.
3. `ts` is within the allowed clock skew.
4. The action `id` has not already been executed.
5. The delegation signature verifies against `principal`, and `principal` is trusted by this gateway.
6. The delegation is for this `agent`, is valid now, and has not been revoked.
7. `tool` is listed in the delegation, and if the delegation lists `args` for it, no other argument names are present.
8. Any amount is a non-negative integer and within `max_amount`.
9. If the amount is above `step_up_above`, enough valid approvals from distinct trusted approvers exist for this exact action. An approver MUST NOT be the agent that sent the action.

A gateway MUST treat malformed or unexpected input as a deny, never as an error, and MUST write every decision, allow or deny, to an append-only log. A gateway MUST stop honoring a delegation once it has been revoked. A gateway MUST NOT return tool error text to the agent.

## Audit log

Each entry contains the previous entry's hash, so editing or deleting a middle entry breaks the chain. Each entry's hash is also signed by the gateway's key (signing input: `"sigact-v0.1:log\n" + entry_hash`), so nobody without that key can rewrite history and re-chain it. Deleting entries from the end of the log is not detectable unless the head hash is anchored somewhere the gateway operator cannot edit.

## Not in v0.1

Audience binding (tying an action and delegation to one gateway), cumulative limits across chained actions, revocation lists and distribution, sub-delegation (agent to agent), anchored log checkpoints, multi-party delegations, and message-level encryption. See the README for the current list of known gaps and [THREAT_MODEL.md](THREAT_MODEL.md) for the threat model.
