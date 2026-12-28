# Security

This is draft v0.1 reference code. It has had no independent security review. Don't use it in production.

## Reporting a vulnerability

Please don't open a public issue for a vulnerability.

Report it privately:
- GitHub: Security tab, "Report a vulnerability"
- Email: hello@konstantin.ai

I'll reply within 48 hours. I'll tell you if I can reproduce it and when I expect a fix. If you want credit, I'll credit you in the release notes. If you want to publish, I ask for 90 days to fix first, and I'm open to less if the fix ships sooner.

## In scope

- Bypassing signature, delegation, approval, or limit checks
- Replay of an action, approval, or delegation
- Altering an action after signing
- Breaking audit log integrity
- Input that crashes the gateway or skips the audit log
- Canonicalization or parsing tricks that change what gets verified versus what gets run

## Out of scope

- Items already listed under "Known gaps" in the README or "Out of scope" in [THREAT_MODEL.md](THREAT_MODEL.md)
- The demo's local key handling (`Ed25519Signer` is for demos)
- Denial of service against the demo

Not sure if something counts? Send it anyway.
