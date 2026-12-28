# Threat model (draft v0.1)

Written against the code in this repo, and each row below points at a test. If a row is wrong, that is a bug in this document. Please report it.

## What this protects

An agent can only run an action if a trusted principal delegated it, an approver signed it where the delegation requires that, and the gateway checked all of it. Every decision, allow or deny, is recorded in a log where tampering is detectable.

## Assets

- Tool credentials (held by the gateway)
- Principal, approver and gateway signing keys
- The audit log
- The integrity of delegations, actions and approvals

## Actors

- **Principal.** Signs delegations. Trusted for its own scope.
- **Agent.** Untrusted. May be buggy, prompt-injected or malicious. Can send any bytes, including validly self-signed malformed objects.
- **Approver.** Trusted for the approvals it signs. Cannot approve its own agent's action.
- **Gateway operator.** Trusted to run the gateway honestly. See "What the log proves".
- **Tool.** Runs only what the gateway sends it.

## Trust assumptions

- The gateway process and host are not compromised.
- Principal, approver and gateway private keys are not leaked.
- The gateway's `trusted_principals` and `approvers` lists are configured correctly. Nothing in v0.1 helps you manage them.
- The gateway receives already-parsed objects. The JSON parser in front of it is out of scope. See "Canonicalization".
- Clocks are roughly in sync (default skew 300 seconds).
- In a real deployment the gateway runs in its own process or host, separate from the agent. The demo does not enforce this.

## Threats and what the code does

| Threat | Mitigation | Test | Gap |
|---|---|---|---|
| Agent edits an action after signing | Ed25519 signature over the canonical payload, plus `args_sha256` | `test_denies_tampered_args` | none known |
| Anyone edits a delegation (raises limits) | Principal signature covers the whole delegation | `test_tampered_delegation_limits` | none known |
| Signature on one object type reused as another | Type is inside the signed bytes | `test_signature_cannot_change_type` | none known |
| Forged delegation | Issuer must be in `trusted_principals` | `test_untrusted_principal` | no key management or rotation |
| Replay of an action | Action id recorded before the tool runs, under a lock | `test_denies_replay`, `test_concurrent_replay_executes_once` | memory only, resets on restart, single process |
| Replay of an action on a different gateway | none | none | **No audience binding.** Two gateways that trust the same principal both accept the same action inside the skew window. |
| Replay of an approval | Bound to one action id and digest | `test_approval_is_bound_to_one_action` | none known |
| Agent exceeds limits | `max_amount` and `step_up_above`, checked on `args["amount"]` | `test_hard_limit_applies_even_with_approval` | per action only. Splitting a payment into pieces under `step_up_above` skips approval. |
| Tool reads an argument the policy didn't check | Optional `args` allowlist in the delegation | `test_unexpected_args_are_rejected` | Without the allowlist, extra arguments reach the tool. No destination or rate policy. |
| Approver is the agent, or one person approves twice | Agent id is excluded, approvals count distinct approvers | `test_agent_cannot_approve_its_own_action`, `test_two_approvals_required` | principal and approver may still be the same person |
| Malformed or hostile input | Shape checks, then a catch-all that denies and logs | `test_self_signed_junk_is_denied_and_logged`, `test_junk_approvals_do_not_crash` | an unauthenticated sender can still grow the log |
| Agent obtains tool credentials | Gateway calls the tool. Tool errors are not echoed to the caller. | `test_tool_error_text_is_not_returned_or_logged` | Holds only if the gateway is a separate process. The demo runs everything in one. |
| Audit log rewritten | Hash chain, plus a gateway signature on every entry | `test_rewritten_and_rechained_log_fails_signature` | **Signing is optional in the library** (`log_signer`). Without it the chain only catches accidental edits. The CLI requires the key. Tail truncation is not detectable. |
| Log verifier fed garbage | Verifier returns a failure instead of raising | `test_log_verifier_survives_garbage` | none known |

## Canonicalization

`canonical()` is simplified and is not RFC 8785. Exactly what differs:

- Keys sort by Unicode code point. RFC 8785 sorts by UTF-16 code unit. They differ for characters outside the Basic Multilingual Plane.
- No Unicode normalization. Two strings that look the same can sign differently.
- No floats. Integers are unbounded in Python. Other languages lose precision above 2^53, so a second implementation must reject larger values.
- Duplicate keys: Python's JSON parser keeps the last one. A second implementation that keeps the first would verify different content. Parsers in front of a gateway MUST reject duplicate keys. The reference gateway does not parse JSON itself, so it cannot enforce this.

## What the log proves

The log is signed by the gateway key. It proves what the gateway says it decided, not that the gateway told the truth. A compromised gateway can write a clean-looking log. Anchoring the head hash somewhere the operator can't edit is how you close that, and it isn't built.

A verifier must be given the gateway's key id from somewhere other than the log. The demo prints it.

## Out of scope for v0.1

Cumulative budgets, revocation lists and distribution, sub-delegation, key rotation and compromise recovery, audience binding, anchored log checkpoints, multi-process state, side channels, a compromised gateway host, network and transport security.
