# Architecture — `ledger-guard`

`ledger-guard` is a deterministic double-entry financial verification boundary, idempotency gate, and Ed25519-signed dry-run diff engine designed to sit between probabilistic AI agents and core ledger execution. It uses the Go standard library only and strictly forbids floating-point arithmetic across all financial packages.

## 1. Layer Boundaries & Dependency Graph

Package boundaries and the zero-floating-point invariant are continuously verified by AST inspection in [`internal/domain/arch_test.go`](../internal/domain/arch_test.go):

| Layer | Packages | Responsibilities | Allowed Internal Dependencies |
|---|---|---|---|
| **Domain** | `internal/domain` | Exact `int64` minor-unit `Money`, overflow-checked arithmetic, `Account`, `ProposedAction`, `DryRunDiff`, `SignedReceipt`, `ViolationCode`, `ReconciliationReport` | None (stdlib `errors`, `fmt`, `math`, `math/big`, `strings`, `time`; zero `net/http`, `os/exec`, `os`, `float32`/`float64`) |
| **Verification Engine** | `internal/verifier` | `LedgerReader` port, canonical SHA-256 payload/diff hashing, double-entry conservation, risk & 10x decimal-shift anomaly guards, idempotency cache, Ed25519 receipt signing & verification | `internal/domain` only (zero `net/http`, `os/exec`, `os`, `float32`/`float64`) |
| **Core Ledger Store** | `internal/ledger` | Thread-safe double-entry `Store` implementing `verifier.LedgerReader`, atomic receipt-gated `Commit`, serialized `VerifyAndCommit`, full `big.Int` balance-sheet `Reconcile` | `internal/domain`, `internal/verifier` (zero `net/http`, `os/exec`, `float32`/`float64`) |
| **HTTP API Adapter** | `internal/api` | Standard-library `net/http` JSON endpoints (`/v1/proposals/verify`, `/v1/proposals/commit`, `/v1/accounts`, `/v1/reconcile`, `/health`) | `internal/domain`, `internal/ledger`, `internal/verifier` (zero `float32`/`float64`) |
| **Simulation & CLI** | `internal/sim`, `cmd/ledger-guard` | 11-scenario adversarial/concurrency suite, report writer, CLI (`serve`, `simulate`, `version`) | All internal packages |

## 2. Two-Phase Cryptographically Bound Verification & Commit Flow

```mermaid
sequenceDiagram
    participant Agent as AI Agent / Planner
    participant API as internal/api (HTTP)
    participant Engine as internal/verifier.Engine
    participant Store as internal/ledger.Store

    Agent->>API: POST /v1/proposals/verify (ProposedAction)
    API->>Engine: Verify(proposal)
    Engine->>Engine: 1. Length-prefixed SHA-256 PayloadHash
    Engine->>Engine: 2. Idempotency Gate (replay vs 409 conflict)
    Engine->>Store: Read accounts, daily debit volume, currency totals
    Engine->>Engine: 3. Check double-entry, ceilings, velocity, overdraft, 10x shift
    Engine->>Engine: 4. Compute DryRunDiff + DiffHash + big.Int conservation
    Engine->>Engine: 5. Sign Ed25519 SignedReceipt(PayloadHash, DiffHash, TTL)
    Engine-->>API: VerificationVerdict + SignedReceipt
    API-->>Agent: 200 OK (or 409 Conflict / 422 Unprocessable Entity)

    Agent->>API: POST /v1/proposals/commit (ProposedAction + SignedReceipt)
    API->>Store: Commit(proposal, receipt, expectedPubKey)
    Note over Store: Acquire exclusive write lock (s.mu.Lock)
    Store->>Store: Verify idempotency replay & single-use receipt ID
    Store->>Store: Verify Ed25519 signature & receipt TTL
    Store->>Store: Recompute PayloadHash & live DryRunDiff -> DiffHash
    Store->>Store: Reject on any state drift (RECEIPT_STATE_MISMATCH)
    Store->>Store: Atomically apply account deltas & append JournalEntry
    Store-->>API: Immutable JournalEntry
    API-->>Agent: 200 OK (or 403 / 409 / 422)
```

## 3. Financial & Cryptographic Invariants

- **Zero Floating-Point Arithmetic:** Every monetary value is represented as exact `int64` minor units (rupiah-sen / cents) with checked overflow (`CheckedAddInt64`, `CheckedSubInt64`, `MulInt64`) and arbitrary-precision `math/big.Int` balance-sheet aggregates. AST tests fail the build if `float32`, `float64`, or any float literal appears in non-test financial packages.
- **Double-Entry Conservation:** Every transaction must satisfy `sum(debits) == sum(credits)` per currency (`IDR`, `USD`, `SGD`), and `Reconcile()` replays every committed `JournalEntry` from opening balances in `math/big.Int` to prove zero drift.
- **Idempotency & Mutation Protection:** Canonical length-prefixed SHA-256 hashing (`HashProposal`) binds each `idempotency_key` to its exact legs and metadata. Identical retries return `APPROVED_REPLAY` / `replayed=true`; reusing a key with any altered leg triggers `IDEMPOTENCY_CONFLICT` (`409 Conflict`).
- **TOCTOU & Post-Approval Tamper Resistance:** `Store.Commit` re-verifies the Ed25519 signature, expiration timestamp, `PayloadHash`, and live `DiffHash` under an exclusive write lock. Any concurrent balance change or 1-minor-unit payload tamper causes `RECEIPT_STATE_MISMATCH` (`409`).
- **Hallucination & Compliance Guardrails:** Integer-only decimal-shift anomaly detection (against explicit invoice `reference_amount` or account `typical_debit_minor`), per-currency transaction ceilings, per-account UTC daily debit velocity limits, self-transfer wash-loop rejection, currency-mismatch rejection, and `FROZEN`/`SANCTIONED`/`CLOSED` account blocks.

## 4. Operational Trade-Offs

| Area | Design Choice | Trade-Off & Mitigation |
|---|---|---|
| **Storage Engine** | In-memory `sync.RWMutex`-protected `ledger.Store` | Deterministic sub-100 µs verify+commit and zero external database dependencies for verification and simulation; durable production deployment requires backing `Store` with a serializable ACID database (e.g., PostgreSQL `SERIALIZABLE` or append-only WAL) behind the same `LedgerReader`/commit contract. |
| **Signing Key Lifecycle** | Ephemeral Ed25519 keypair generated at startup unless injected | Zero key-material files on disk by default; production deployments should load keys from an HSM/KMS and rotate `key_id` across verifiers and committers. |
| **Two-Phase Optimistic Locking** | `Verify` reads a snapshot and binds `DiffHash`; `Commit` rejects if account state changed in between | Eliminates TOCTOU races without holding write locks during agent network round-trips; hot accounts under high concurrent contention should use `VerifyAndCommit` or retry on `RECEIPT_STATE_MISMATCH`. |
| **Unbounded In-Memory Caches** | `idempotency` and `committedReceipts` maps grow with unique keys | Guarantees indefinite replay protection within a process lifetime; long-running services require durable TTL/archival storage with database unique constraints. |
