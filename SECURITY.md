# Security Policy

## Scope

`ledger-guard` enforces double-entry financial invariants, exact `int64`/`math/big.Int` minor-unit arithmetic, SHA-256 idempotency conflict detection, and Ed25519-signed dry-run state binding before ledger commit.

### In-Scope Vulnerability Classes

- Any violation of double-entry conservation (`sum(debits) != sum(credits)` or balance-sheet drift on `Reconcile()`).
- Integer overflow/underflow, silent wraparound, or introduction of floating-point arithmetic in financial paths.
- Idempotency key collision/canonicalization ambiguity, replay of mutated payloads, or double-commit under concurrency.
- Ed25519 receipt forgery, expiration bypass, cross-proposal receipt reuse, or TOCTOU state-diff bypass at commit time.
- Bypass of overdraft, daily velocity, transaction ceiling, currency-mismatch, self-transfer, or sanctioned/frozen account guards.

### Operational Hardening Requirements

- **Authenticate API Callers:** `internal/api` does not bundle caller authentication or mTLS. Deploy behind an authenticated internal gateway and separate planner identities from commit privileges where required.
- **Key Management:** Production deployments must provision Ed25519 signing keys from an HSM or KMS rather than ephemeral startup keys, and enforce strict `ReceiptTTL` windows.
- **Durable ACID Storage:** The built-in `ledger.Store` is an in-memory reference store; production deployments holding real funds must persist accounts, journals, idempotency records, and consumed receipts in a serializable ACID database.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

1. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab), or contact the repository maintainer privately.
2. Include a minimal reproduction (`ProposedAction` JSON, initial account state, and expected vs. observed verdict/reconciliation).
3. Expect an initial acknowledgment within 3 business days and coordinated disclosure once a fix is verified.
