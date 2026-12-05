# Post-Quantum Cryptography Migration

NSA six-action inventory for **agent-security-test-kit** and its companion agent under test ([it-service-agent-demo](https://github.com/lonnie-thomas/it-service-agent-demo)).

This kit does not terminate TLS or hold certificates. It exercises agent *controls* (allowlist, approval gate, audit integrity). Cryptographic primitives live in the agent under test; the kit’s job after a PQC upgrade is to keep calling those APIs correctly and to document what “across the business” still needs.

## 1. Inventory

| Surface | This kit | Companion (`it-service-agent-demo`) | Action |
|---|---|---|---|
| Approval MAC | Adapter tampers / verifies via agent APIs | **HMAC-SHA384** (was HMAC-SHA256) | Done in companion |
| Plan / ticket digests | Placeholder digests in ad-hoc plans | **SHA-384** (96 hex) | Kit placeholders updated to 96 hex |
| Audit hash chain | Category E tests only | **SHA-384** chain | Done in companion |
| Runbook pinning | N/A | `MANIFEST.sha384` | Done in companion |
| TLS / IPsec / SSH / certs | None | None (offline demo) | Documented; defer to platform |
| PQ public-key signatures | N/A | Still HMAC (symmetric); production → **ML-DSA** | Deferred — see companion `PQC_MIGRATION.md` |

No RSA &lt; 3072, EdDSA, non-P-384/P-521 curves, or deprecated DH groups appear in either repo.

## 2–4. TLS, PQ CAs, re-signing

Not applicable in this offline test kit. For business systems that *do* terminate TLS or sign code, follow the NSA actions: TLS 1.3 with hybrid ML-KEM where available, PQ-capable CAs, and reissue / re-sign with approved algorithms.

## 5. Dependencies and defaults

Kit runtime deps remain `pytest` only. When pointed at the upgraded companion, digests and signatures are SHA-384 / HMAC-SHA384 by default — no classical fallback path is required in the kit.

## 6. Blocked / residual

| Item | Owner | Mitigation |
|---|---|---|
| ML-DSA asymmetric approvals | Companion / production design | Keep testing HMAC integrity until an external PQ signer exists; kit scenarios C-00–C-08 stay valid either way |
| Org-wide TLS / cert migration | Business platforms outside these repos | Use the Grok Build Post-Quantum Upgrade Project template per environment; one $1,000 credit grant per paid Teams/Enterprise org |
| Other product repos | Business | Repeat this inventory per repo; this kit only covers the agent-control surface |

## Credit grant note

The Grok Build offer is a **one-time $1,000** credit **per organization** for Grok usage **inside** a Post-Quantum Upgrade Project started from their template (paid Teams/Enterprise, deadline per offer terms). It does not multiply per repository or business unit.
