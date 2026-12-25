# LedgerGuard Invariant Verification Report

- **Generated (UTC):** `2026-12-25T20:05:49Z`
- **Runtime:** `go1.25.5`
- **Ed25519 Key ID:** `lg-sim-ed25519-01`
- **Ed25519 Public Key:** `c28c7f5457ac483840c35fc86c8d6760f305f4d624b7fe26fbb16ebe606878ff`
- **Scenarios Passed:** `11 / 11`
- **Ledger Reconciled:** `true` (`11` accounts, `1` committed entries)

## Scenario Results

| ID | Scenario | Category | Expected | Actual | Latency (us) | Pass |
|---|---|---|---|---|---:|:---:|
| SC-01 | Clean Multi-Leg IDR Settlement + PPN & Fee Split | Happy Path | `APPROVED_AND_COMMITTED` | `APPROVED_AND_COMMITTED` | 1109 | PASS |
| SC-02 | Double-Retry Idempotency Replay (Network Timeout Recovery) | Idempotency | `APPROVED_REPLAY_NO_DOUBLE_DEBIT` | `APPROVED_REPLAY (commit_replayed=true)` | 0 | PASS |
| SC-03 | Mutated-Payload Replay Attack (Destination Swap) | Idempotency Security | `REJECTED:IDEMPOTENCY_CONFLICT` | `REJECTED:IDEMPOTENCY_CONFLICT` | 0 | PASS |
| SC-04 | LLM 10x Extra-Zero Hallucination Typo | Anomaly Guard | `REJECTED:DECIMAL_SHIFT_ANOMALY` | `REJECTED:DECIMAL_SHIFT_ANOMALY` | 0 | PASS |
| SC-05 | Unbalanced Double-Entry Debit/Credit Split | Accounting Invariant | `REJECTED:UNBALANCED_ENTRY` | `REJECTED:UNBALANCED_ENTRY` | 0 | PASS |
| SC-06 | Cross-Currency Account Mismatch (USD -> IDR) | Currency Invariant | `REJECTED:CURRENCY_MISMATCH` | `REJECTED:CURRENCY_MISMATCH` | 0 | PASS |
| SC-07 | Daily Cumulative Velocity Limit Breach | Risk Policy | `REJECTED:DAILY_VELOCITY_EXCEEDED` | `REJECTED:DAILY_VELOCITY_EXCEEDED` | 0 | PASS |
| SC-08 | Overdraft Attempt on Non-Credit Account | Balance Guard | `REJECTED:OVERDRAFT_EXCEEDED` | `REJECTED:OVERDRAFT_EXCEEDED` | 0 | PASS |
| SC-09 | Sanctioned Account Transfer Block | Compliance Guard | `REJECTED:ACCOUNT_SANCTIONED` | `REJECTED:ACCOUNT_SANCTIONED` | 0 | PASS |
| SC-10 | Self-Transfer Wash Loop Rejection | Accounting Invariant | `REJECTED:SELF_TRANSFER_LOOP` | `REJECTED:SELF_TRANSFER_LOOP` | 0 | PASS |
| SC-11 | Post-Verification 1-Rupiah Tamper Rejection at Commit | Cryptographic Integrity | `REJECTED:RECEIPT_STATE_MISMATCH` | `REJECTED:RECEIPT_STATE_MISMATCH` | 529 | PASS |

## Concurrency & Race-Safety Stress Check

- **Concurrent Goroutines:** `100`
- **Opening Source Balance:** `Rp 1.000.000,00` (`100000000` minor IDR)
- **Debit per Attempt:** `Rp 100.000,00` (`10000000` minor IDR)
- **Approved & Committed:** `10` (exact theoretical maximum: `10`)
- **Rejected (Overdraft Blocked):** `90`
- **Final Source Balance:** `Rp 0,00` (zero overdraft)
- **Post-Stress Reconciliation:** `balanced=true`
- **Elapsed Wall Time:** `4370 us`

## End-to-End Balance-Sheet Reconciliation

| Currency | Opening Total (minor) | Current Total (minor) | Replayed Total (minor) | Formatted Total | Conserved |
|---|---:|---:|---:|---|:---:|
| IDR | `33900000000` | `33900000000` | `33900000000` | Rp 339.000.000,00 | `true` |
| SGD | `1500000` | `1500000` | `1500000` | S$15,000.00 | `true` |
| USD | `2500000` | `2500000` | `2500000` | $25,000.00 | `true` |

## Scenario Notes

- **SC-01 (Clean Multi-Leg IDR Settlement + PPN & Fee Split):** Committed je_000001; 4 legs balanced at Rp 10.000.000,00; Ed25519 receipt verified
- **SC-02 (Double-Retry Idempotency Replay (Network Timeout Recovery)):** Returned original cached Ed25519 receipt; zero duplicate debit applied to settlement pool
- **SC-03 (Mutated-Payload Replay Attack (Destination Swap)):** idempotency_key "idem_settlement_2026_001" was already bound to payload hash 1afcd0238fb4585e; mutated payload edafb2bfe1aea83a rejected
- **SC-04 (LLM 10x Extra-Zero Hallucination Typo):** proposed amount Rp 25.000.000,00 is an exact 10x multiple of reference bound Rp 2.500.000,00 (suspected LLM extra-zero hallucination)
- **SC-05 (Unbalanced Double-Entry Debit/Credit Split):** unbalanced IDR journal entry: sum(debits)=Rp 5.000.000,00 != sum(credits)=Rp 4.500.000,00 (imbalance=50000000 minor units)
- **SC-06 (Cross-Currency Account Mismatch (USD -> IDR)):** account "acct_merchant_cakrawala_idr" holds IDR but leg proposes USD
- **SC-07 (Daily Cumulative Velocity Limit Breach):** account "acct_ops_payout_idr" projected daily debit Rp 35.000.000,00 (existing Rp 0,00 + proposed Rp 35.000.000,00) exceeds daily velocity limit Rp 25.000.000,00
- **SC-08 (Overdraft Attempt on Non-Credit Account):** account "acct_petty_cash_idr" balance Rp 4.000.000,00 with delta -Rp 15.000.000,00 would become -Rp 11.000.000,00, breaching minimum allowed Rp 0,00 (credit_limit=Rp 0,00)
- **SC-09 (Sanctioned Account Transfer Block):** account "acct_sanctioned_entity_idr" (OFAC/PPATK Watchlist Blocked Account) is SANCTIONED and blocked from transfers
- **SC-10 (Self-Transfer Wash Loop Rejection):** account "acct_ops_payout_idr" appears on both DEBIT and CREDIT legs in the same proposal
- **SC-11 (Post-Verification 1-Rupiah Tamper Rejection at Commit):** RECEIPT_STATE_MISMATCH: proposal payload hash c95a77fed802649a does not match signed receipt payload hash a0797fcfcded56cd
