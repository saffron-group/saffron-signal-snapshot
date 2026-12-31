# saffron-signal-snapshot

MIT-licensed, selector-free challenge classifier (`SignalSnapshot`), RFC 9421 Web Bot Auth Ed25519 signer/verifier, and fail-closed HTTP 402 budget state machine extracted from **Saffron Browser** (`saffronbrowser.com`).

## Why This Exists
Brittle vendor CSS selectors (`#cf-challenge-running`, `.px-captcha`) break every time a WAF rotates its DOM. `saffron-signal-snapshot` classifies roadblocks deterministically from HTTP status codes, headers, and structural invariants, then routes cleanly to backoff, RFC 9421 cryptographic identity, HTTP 402 settlement, or Human-in-the-Loop (HITL) takeover.

## Included Modules (`src/ed31/`)
- `signal_snapshot.py`: 7-tier fail-closed challenge classifier + Unicode/CSS indirect prompt-injection DOM sanitizer.
- `rfc9421_signer.py`: Ed25519 HTTP Message Signer, case-insensitive fail-closed verifier, and `Content-Digest`-bound self-signed JWKS directory builder with dual-key overlap rotation.
- `http402_budget.py`: Exact-`Decimal` 4-state idempotent spend controller with atomic quote reservations + Ed25519 Signed Execution Receipts.

## Quickstart & Tests
```bash
pip install -e .
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Managed Cloud Runtime
Need sub-200ms Firecracker microVM warm pools, W3C WebDriver BiDi isolated realms, WebRTC HITL takeover, and SOC 2 PII-redacted replay out of the box? Run this stack hosted at **[saffronbrowser.com](https://saffronbrowser.com)**.
