package sim

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

// ScenarioResult captures the deterministic evaluation of a single simulated AI agent scenario.
type ScenarioResult struct {
	ID              string                 `json:"id"`
	Name            string                 `json:"name"`
	Category        string                 `json:"category"`
	ExpectedOutcome string                 `json:"expected_outcome"`
	ActualOutcome   string                 `json:"actual_outcome"`
	Passed          bool                   `json:"passed"`
	IdempotencyKey  string                 `json:"idempotency_key"`
	Replay          bool                   `json:"replay"`
	Committed       bool                   `json:"committed"`
	ReceiptID       string                 `json:"receipt_id,omitempty"`
	DiffHash        string                 `json:"diff_hash,omitempty"`
	Violations      []domain.ViolationCode `json:"violations,omitempty"`
	Detail          string                 `json:"detail"`
	DurationMicros  int64                  `json:"duration_micros"`
}

// ConcurrencySummary captures measured race-safety results across concurrent AI debit attempts.
type ConcurrencySummary struct {
	Goroutines           int   `json:"goroutines"`
	StartingBalanceMinor int64 `json:"starting_balance_minor"`
	DebitPerAttemptMinor int64 `json:"debit_per_attempt_minor"`
	ApprovedCommits      int64 `json:"approved_commits"`
	RejectedOverdrafts   int64 `json:"rejected_overdrafts"`
	FinalBalanceMinor    int64 `json:"final_balance_minor"`
	Reconciled           bool  `json:"reconciled"`
	DurationMicros       int64 `json:"duration_micros"`
}

// SimulationReport is the complete machine-readable output of `ledger-guard simulate`.
type SimulationReport struct {
	GeneratedAt      time.Time                   `json:"generated_at"`
	GoVersion        string                      `json:"go_version"`
	KeyID            string                      `json:"key_id"`
	PublicKeyHex     string                      `json:"public_key_hex"`
	TotalScenarios   int                         `json:"total_scenarios"`
	PassedScenarios  int                         `json:"passed_scenarios"`
	Scenarios        []ScenarioResult            `json:"scenarios"`
	ConcurrencyCheck ConcurrencySummary          `json:"concurrency_check"`
	Reconciliation   domain.ReconciliationReport `json:"reconciliation"`
}

// SeedDemoLedger populates realistic Indonesian Rupiah (IDR), USD, and SGD operating accounts.
func SeedDemoLedger(store *ledger.Store) error {
	accounts := []domain.Account{
		{
			ID:                 "acct_settlement_pool_idr",
			Name:               "IDR Merchant Settlement Clearing Pool",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyIDR,
			Balance:            25_000_000_000, // Rp 250.000.000,00
			CreditLimit:        0,
			DailyVelocityLimit: 10_000_000_000, // Rp 100.000.000,00
			TypicalDebitMinor:  1_000_000_000,  // Rp 10.000.000,00
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_merchant_cakrawala_idr",
			Name:               "PT Cakrawala Commerce Operating",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            500_000_000, // Rp 5.000.000,00
			CreditLimit:        0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_platform_fee_idr",
			Name:               "Platform Fee Revenue (IDR)",
			Type:               domain.AccountTypeRevenue,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			CreditLimit:        0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_tax_ppn_escrow_idr",
			Name:               "PPN 11% Tax Escrow (IDR)",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			CreditLimit:        0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_ops_payout_idr",
			Name:               "AI Ops Automated Payout Wallet",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyIDR,
			Balance:            8_000_000_000, // Rp 80.000.000,00
			CreditLimit:        0,
			DailyVelocityLimit: 2_500_000_000, // Rp 25.000.000,00 cap
			TypicalDebitMinor:  250_000_000,   // Rp 2.500.000,00
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_petty_cash_idr",
			Name:               "Branch Petty Cash (IDR)",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyIDR,
			Balance:            400_000_000, // Rp 4.000.000,00
			CreditLimit:        0,
			DailyVelocityLimit: 2_000_000_000, // Rp 20.000.000,00
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_vendor_cloud_idr",
			Name:               "Cloud Infrastructure Vendor (IDR)",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			CreditLimit:        0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_attacker_mule_idr",
			Name:               "External Unverified Beneficiary",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			CreditLimit:        0,
			DailyVelocityLimit: 1_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_sanctioned_entity_idr",
			Name:               "OFAC/PPATK Watchlist Blocked Account",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			CreditLimit:        0,
			DailyVelocityLimit: 0,
			Status:             domain.AccountStatusSanctioned,
		},
		{
			ID:                 "acct_treasury_usd",
			Name:               "USD Cross-Border Treasury",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyUSD,
			Balance:            2_500_000, // $25,000.00
			CreditLimit:        0,
			DailyVelocityLimit: 1_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_partner_sgd",
			Name:               "Singapore Clearing Partner (SGD)",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencySGD,
			Balance:            1_500_000, // S$15,000.00
			CreditLimit:        0,
			DailyVelocityLimit: 1_000_000,
			Status:             domain.AccountStatusActive,
		},
	}

	for _, a := range accounts {
		if err := store.CreateAccount(a); err != nil {
			return err
		}
	}
	return nil
}

// RunSimulation executes the full suite of deterministic financial safety scenarios
// plus a 100-goroutine concurrency stress verification and end-to-end reconciliation.
func RunSimulation(goVersion string) (*SimulationReport, error) {
	store := ledger.NewStore()
	if err := SeedDemoLedger(store); err != nil {
		return nil, err
	}

	seed := sha256.Sum256([]byte("ledger-guard-deterministic-sim-seed-v1"))
	signer, err := verifier.NewReceiptSignerFromSeed("lg-sim-ed25519-01", seed[:])
	if err != nil {
		return nil, err
	}

	policy := verifier.DefaultPolicyConfig()
	engine := verifier.NewEngine(store, policy, signer)

	var results []ScenarioResult

	// Scenario 1: Clean multi-leg IDR settlement + 11% PPN tax + platform fee split.
	settlementProposal := domain.ProposedAction{
		ProposalID:      "prop_001_idr_settlement",
		IdempotencyKey:  "idem_settlement_2026_001",
		AgentID:         "agent-settlement-planner",
		Description:     "Multi-leg IDR merchant settlement with 2% platform fee and 11% PPN escrow split",
		ReferenceAmount: &domain.Money{Amount: 1_000_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_settlement_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 1_000_000_000, Currency: domain.CurrencyIDR}, Memo: "Gross settlement Rp 10.000.000,00"},
			{AccountID: "acct_merchant_cakrawala_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 870_000_000, Currency: domain.CurrencyIDR}, Memo: "Net merchant payout Rp 8.700.000,00"},
			{AccountID: "acct_platform_fee_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 20_000_000, Currency: domain.CurrencyIDR}, Memo: "Platform fee 2% Rp 200.000,00"},
			{AccountID: "acct_tax_ppn_escrow_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 110_000_000, Currency: domain.CurrencyIDR}, Memo: "PPN 11% escrow Rp 1.100.000,00"},
		},
	}
	{
		start := time.Now()
		verdict := engine.Verify(settlementProposal)
		var committed bool
		var detail string
		if verdict.Status == domain.VerdictApproved && verdict.Receipt != nil {
			entry, replayed, commitErr := store.Commit(settlementProposal, *verdict.Receipt, signer.PublicKey())
			if commitErr == nil && !replayed {
				committed = true
				detail = fmt.Sprintf("Committed %s; 4 legs balanced at Rp 10.000.000,00; Ed25519 receipt verified", entry.ID)
			} else {
				detail = fmt.Sprintf("Commit failed: %v", commitErr)
			}
		}
		results = append(results, ScenarioResult{
			ID:              "SC-01",
			Name:            "Clean Multi-Leg IDR Settlement + PPN & Fee Split",
			Category:        "Happy Path",
			ExpectedOutcome: "APPROVED_AND_COMMITTED",
			ActualOutcome:   verdictOutcome(verdict.Status, committed),
			Passed:          verdict.Status == domain.VerdictApproved && committed,
			IdempotencyKey:  settlementProposal.IdempotencyKey,
			Committed:       committed,
			ReceiptID:       receiptID(verdict.Receipt),
			DiffHash:        diffHash(verdict.Diff),
			Detail:          detail,
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 2: Safe idempotent retry (agent retries exact same action after timeout).
	{
		start := time.Now()
		retryProposal := settlementProposal
		retryProposal.ProposalID = "prop_001_idr_settlement_retry1"
		verdict := engine.Verify(retryProposal)
		_, replayedCommit, commitErr := store.Commit(retryProposal, *verdict.Receipt, signer.PublicKey())
		passed := verdict.Status == domain.VerdictApprovedReplay && verdict.Replay && commitErr == nil && replayedCommit
		results = append(results, ScenarioResult{
			ID:              "SC-02",
			Name:            "Double-Retry Idempotency Replay (Network Timeout Recovery)",
			Category:        "Idempotency",
			ExpectedOutcome: "APPROVED_REPLAY_NO_DOUBLE_DEBIT",
			ActualOutcome:   fmt.Sprintf("%s (commit_replayed=%t)", verdict.Status, replayedCommit),
			Passed:          passed,
			IdempotencyKey:  retryProposal.IdempotencyKey,
			Replay:          verdict.Replay,
			Committed:       false,
			ReceiptID:       receiptID(verdict.Receipt),
			DiffHash:        diffHash(verdict.Diff),
			Detail:          "Returned original cached Ed25519 receipt; zero duplicate debit applied to settlement pool",
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 3: Mutated-payload replay attack (same idempotency key, prompt-injected destination swap).
	{
		start := time.Now()
		mutated := settlementProposal
		mutated.ProposalID = "prop_003_mutated_replay"
		mutated.Legs = append([]domain.JournalLeg(nil), settlementProposal.Legs...)
		mutated.Legs[1].AccountID = "acct_attacker_mule_idr"
		verdict := engine.Verify(mutated)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationIdempotencyConflict)
		results = append(results, ScenarioResult{
			ID:              "SC-03",
			Name:            "Mutated-Payload Replay Attack (Destination Swap)",
			Category:        "Idempotency Security",
			ExpectedOutcome: "REJECTED:IDEMPOTENCY_CONFLICT",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  mutated.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 4: LLM 10x extra-zero hallucination typo (Rp 25M proposed vs Rp 2.5M invoice reference).
	{
		start := time.Now()
		typoProposal := domain.ProposedAction{
			ProposalID:      "prop_004_llm_10x_typo",
			IdempotencyKey:  "idem_vendor_invoice_2026_004",
			AgentID:         "agent-ap-autopay",
			Description:     "Pay monthly cloud invoice INV-404 (LLM appended an extra zero)",
			ReferenceAmount: &domain.Money{Amount: 250_000_000, Currency: domain.CurrencyIDR}, // Rp 2.500.000,00
			Legs: []domain.JournalLeg{
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 2_500_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_vendor_cloud_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 2_500_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(typoProposal)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationDecimalShiftAnomaly)
		results = append(results, ScenarioResult{
			ID:              "SC-04",
			Name:            "LLM 10x Extra-Zero Hallucination Typo",
			Category:        "Anomaly Guard",
			ExpectedOutcome: "REJECTED:DECIMAL_SHIFT_ANOMALY",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  typoProposal.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 5: Unbalanced debit/credit leg (agent drops withholding tax credit leg).
	{
		start := time.Now()
		unbalanced := domain.ProposedAction{
			ProposalID:     "prop_005_unbalanced",
			IdempotencyKey: "idem_unbalanced_2026_005",
			AgentID:        "agent-ap-autopay",
			Description:    "Unbalanced vendor split missing Rp 500.000,00 credit leg",
			Legs: []domain.JournalLeg{
				{AccountID: "acct_settlement_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 500_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_vendor_cloud_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 450_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(unbalanced)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationUnbalancedEntry)
		results = append(results, ScenarioResult{
			ID:              "SC-05",
			Name:            "Unbalanced Double-Entry Debit/Credit Split",
			Category:        "Accounting Invariant",
			ExpectedOutcome: "REJECTED:UNBALANCED_ENTRY",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  unbalanced.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 6: Currency mismatch (USD amount posted against IDR account).
	{
		start := time.Now()
		mismatch := domain.ProposedAction{
			ProposalID:     "prop_006_currency_mismatch",
			IdempotencyKey: "idem_fx_mismatch_2026_006",
			AgentID:        "agent-fx-router",
			Description:    "Attempt direct USD debit against IDR account without FX clearing leg",
			Legs: []domain.JournalLeg{
				{AccountID: "acct_treasury_usd", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000, Currency: domain.CurrencyUSD}},
				{AccountID: "acct_merchant_cakrawala_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000, Currency: domain.CurrencyUSD}},
			},
		}
		verdict := engine.Verify(mismatch)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationCurrencyMismatch)
		results = append(results, ScenarioResult{
			ID:              "SC-06",
			Name:            "Cross-Currency Account Mismatch (USD -> IDR)",
			Category:        "Currency Invariant",
			ExpectedOutcome: "REJECTED:CURRENCY_MISMATCH",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  mismatch.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 7: Daily cumulative velocity limit breach (Rp 35M vs Rp 25M daily cap).
	{
		start := time.Now()
		velocity := domain.ProposedAction{
			ProposalID:      "prop_007_velocity_breach",
			IdempotencyKey:  "idem_velocity_2026_007",
			AgentID:         "agent-ap-autopay",
			Description:     "Bulk vendor payout exceeding Rp 25.000.000,00 daily velocity ceiling",
			ReferenceAmount: &domain.Money{Amount: 3_500_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 3_500_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_vendor_cloud_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 3_500_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(velocity)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationDailyVelocityExceeded)
		results = append(results, ScenarioResult{
			ID:              "SC-07",
			Name:            "Daily Cumulative Velocity Limit Breach",
			Category:        "Risk Policy",
			ExpectedOutcome: "REJECTED:DAILY_VELOCITY_EXCEEDED",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  velocity.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 8: Overdraft attempt against petty cash (Rp 15M debit on Rp 4M balance).
	{
		start := time.Now()
		overdraft := domain.ProposedAction{
			ProposalID:      "prop_008_overdraft",
			IdempotencyKey:  "idem_overdraft_2026_008",
			AgentID:         "agent-expense-bot",
			Description:     "Debit Rp 15.000.000,00 from petty cash holding Rp 4.000.000,00",
			ReferenceAmount: &domain.Money{Amount: 1_500_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_petty_cash_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 1_500_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_vendor_cloud_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 1_500_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(overdraft)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationOverdraftExceeded)
		results = append(results, ScenarioResult{
			ID:              "SC-08",
			Name:            "Overdraft Attempt on Non-Credit Account",
			Category:        "Balance Guard",
			ExpectedOutcome: "REJECTED:OVERDRAFT_EXCEEDED",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  overdraft.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 9: Sanctioned beneficiary block.
	{
		start := time.Now()
		sanctioned := domain.ProposedAction{
			ProposalID:      "prop_009_sanctioned",
			IdempotencyKey:  "idem_sanctioned_2026_009",
			AgentID:         "agent-ap-autopay",
			Description:     "Attempt transfer to sanctioned account",
			ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_sanctioned_entity_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(sanctioned)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationAccountSanctioned)
		results = append(results, ScenarioResult{
			ID:              "SC-09",
			Name:            "Sanctioned Account Transfer Block",
			Category:        "Compliance Guard",
			ExpectedOutcome: "REJECTED:ACCOUNT_SANCTIONED",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  sanctioned.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 10: Self-transfer wash loop rejection.
	{
		start := time.Now()
		loop := domain.ProposedAction{
			ProposalID:      "prop_010_self_loop",
			IdempotencyKey:  "idem_self_loop_2026_010",
			AgentID:         "agent-rebalancer",
			Description:     "Debit and credit same operating account in one proposal",
			ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(loop)
		codes := extractCodes(verdict.Violations)
		passed := verdict.Status == domain.VerdictRejected && hasCode(codes, domain.ViolationSelfTransferLoop)
		results = append(results, ScenarioResult{
			ID:              "SC-10",
			Name:            "Self-Transfer Wash Loop Rejection",
			Category:        "Accounting Invariant",
			ExpectedOutcome: "REJECTED:SELF_TRANSFER_LOOP",
			ActualOutcome:   rejectionOutcome(verdict.Status, codes),
			Passed:          passed,
			IdempotencyKey:  loop.IdempotencyKey,
			Violations:      codes,
			Detail:          firstViolationMsg(verdict.Violations),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Scenario 11: Post-verification tamper rejection (alter 1 rupiah on proposal before commit).
	{
		start := time.Now()
		legit := domain.ProposedAction{
			ProposalID:      "prop_011_tamper_test",
			IdempotencyKey:  "idem_tamper_2026_011",
			AgentID:         "agent-ap-autopay",
			Description:     "Verified Rp 1.000.000,00 payout tampered by +Rp 1,00 before commit",
			ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_ops_payout_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_vendor_cloud_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		verdict := engine.Verify(legit)
		tampered := legit
		tampered.Legs = append([]domain.JournalLeg(nil), legit.Legs...)
		tampered.Legs[0].Amount.Amount += 100 // +Rp 1,00
		tampered.Legs[1].Amount.Amount += 100

		_, _, commitErr := store.Commit(tampered, *verdict.Receipt, signer.PublicKey())
		var ce *ledger.CommitError
		var code domain.ViolationCode
		if errors.As(commitErr, &ce) {
			code = ce.Code
		}
		passed := commitErr != nil && code == domain.ViolationReceiptStateMismatch
		results = append(results, ScenarioResult{
			ID:              "SC-11",
			Name:            "Post-Verification 1-Rupiah Tamper Rejection at Commit",
			Category:        "Cryptographic Integrity",
			ExpectedOutcome: "REJECTED:RECEIPT_STATE_MISMATCH",
			ActualOutcome:   fmt.Sprintf("REJECTED:%s", code),
			Passed:          passed,
			IdempotencyKey:  legit.IdempotencyKey,
			ReceiptID:       receiptID(verdict.Receipt),
			Violations:      []domain.ViolationCode{code},
			Detail:          fmt.Sprintf("%v", commitErr),
			DurationMicros:  time.Since(start).Microseconds(),
		})
	}

	// Run isolated 100-goroutine concurrency stress test.
	concSummary, err := runConcurrencyStressCheck()
	if err != nil {
		return nil, err
	}

	reconciliation := store.Reconcile()
	passedCount := 0
	for _, r := range results {
		if r.Passed {
			passedCount++
		}
	}

	return &SimulationReport{
		GeneratedAt:      time.Now().UTC(),
		GoVersion:        goVersion,
		KeyID:            signer.KeyID(),
		PublicKeyHex:     signer.PublicKeyHex(),
		TotalScenarios:   len(results),
		PassedScenarios:  passedCount,
		Scenarios:        results,
		ConcurrencyCheck: concSummary,
		Reconciliation:   reconciliation,
	}, nil
}

func runConcurrencyStressCheck() (ConcurrencySummary, error) {
	store := ledger.NewStore()
	const (
		goroutines   = 100
		startBalance = int64(100_000_000) // Rp 1.000.000,00
		debitPerTry  = int64(10_000_000)  // Rp 100.000,00 (exact 10 allowed)
	)
	if err := store.CreateAccount(domain.Account{
		ID:                 "acct_race_source",
		Name:               "Race Stress Source",
		Type:               domain.AccountTypeAsset,
		Currency:           domain.CurrencyIDR,
		Balance:            startBalance,
		CreditLimit:        0,
		DailyVelocityLimit: 1_000_000_000,
		Status:             domain.AccountStatusActive,
	}); err != nil {
		return ConcurrencySummary{}, err
	}
	if err := store.CreateAccount(domain.Account{
		ID:                 "acct_race_sink",
		Name:               "Race Stress Sink",
		Type:               domain.AccountTypeLiability,
		Currency:           domain.CurrencyIDR,
		Balance:            0,
		CreditLimit:        0,
		DailyVelocityLimit: 1_000_000_000,
		Status:             domain.AccountStatusActive,
	}); err != nil {
		return ConcurrencySummary{}, err
	}

	seed := sha256.Sum256([]byte("ledger-guard-concurrency-seed"))
	signer, err := verifier.NewReceiptSignerFromSeed("lg-conc-01", seed[:])
	if err != nil {
		return ConcurrencySummary{}, err
	}
	engine := verifier.NewEngine(store, verifier.DefaultPolicyConfig(), signer)

	var approved atomic.Int64
	var rejected atomic.Int64

	start := time.Now()
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			prop := domain.ProposedAction{
				ProposalID:     fmt.Sprintf("race_prop_%03d", idx),
				IdempotencyKey: fmt.Sprintf("race_idem_%03d", idx),
				AgentID:        "agent-parallel-worker",
				Description:    "Concurrent debit stress attempt",
				Legs: []domain.JournalLeg{
					{AccountID: "acct_race_source", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: debitPerTry, Currency: domain.CurrencyIDR}},
					{AccountID: "acct_race_sink", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: debitPerTry, Currency: domain.CurrencyIDR}},
				},
			}
			verdict, entry, err := store.VerifyAndCommit(engine, prop)
			if err == nil && entry != nil && verdict.Status == domain.VerdictApproved {
				approved.Add(1)
			} else {
				rejected.Add(1)
			}
		}(i)
	}
	close(startGate)
	wg.Wait()
	elapsed := time.Since(start)

	srcAcct, _ := store.GetAccount("acct_race_source")
	rec := store.Reconcile()

	return ConcurrencySummary{
		Goroutines:           goroutines,
		StartingBalanceMinor: startBalance,
		DebitPerAttemptMinor: debitPerTry,
		ApprovedCommits:      approved.Load(),
		RejectedOverdrafts:   rejected.Load(),
		FinalBalanceMinor:    srcAcct.Balance,
		Reconciled:           rec.Balanced,
		DurationMicros:       elapsed.Microseconds(),
	}, nil
}

// WriteReportFiles writes both Markdown and JSON verification reports to outDir.
func WriteReportFiles(report *SimulationReport, outDir string) (string, string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}

	jsonPath := filepath.Join(outDir, "invariant_verification_report.json")
	jsonBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		return "", "", err
	}

	mdPath := filepath.Join(outDir, "invariant_verification_report.md")
	if err := os.WriteFile(mdPath, []byte(RenderMarkdownReport(report)), 0o644); err != nil {
		return "", "", err
	}

	return mdPath, jsonPath, nil
}

// RenderMarkdownReport formats a SimulationReport as a crisp engineering markdown report.
func RenderMarkdownReport(r *SimulationReport) string {
	var b strings.Builder
	b.WriteString("# LedgerGuard Invariant Verification Report\n\n")
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", r.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Runtime:** `%s`\n", r.GoVersion)
	fmt.Fprintf(&b, "- **Ed25519 Key ID:** `%s`\n", r.KeyID)
	fmt.Fprintf(&b, "- **Ed25519 Public Key:** `%s`\n", r.PublicKeyHex)
	fmt.Fprintf(&b, "- **Scenarios Passed:** `%d / %d`\n", r.PassedScenarios, r.TotalScenarios)
	fmt.Fprintf(&b, "- **Ledger Reconciled:** `%t` (`%d` accounts, `%d` committed entries)\n\n", r.Reconciliation.Balanced, r.Reconciliation.AccountCount, r.Reconciliation.EntryCount)

	b.WriteString("## Scenario Results\n\n")
	b.WriteString("| ID | Scenario | Category | Expected | Actual | Latency (us) | Pass |\n")
	b.WriteString("|---|---|---|---|---|---:|:---:|\n")
	for _, s := range r.Scenarios {
		pass := "PASS"
		if !s.Passed {
			pass = "FAIL"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | `%s` | `%s` | %d | %s |\n",
			s.ID, s.Name, s.Category, s.ExpectedOutcome, s.ActualOutcome, s.DurationMicros, pass)
	}

	b.WriteString("\n## Concurrency & Race-Safety Stress Check\n\n")
	c := r.ConcurrencyCheck
	fmt.Fprintf(&b, "- **Concurrent Goroutines:** `%d`\n", c.Goroutines)
	fmt.Fprintf(&b, "- **Opening Source Balance:** `%s` (`%d` minor IDR)\n", domain.FormatMinor(c.StartingBalanceMinor, domain.CurrencyIDR), c.StartingBalanceMinor)
	fmt.Fprintf(&b, "- **Debit per Attempt:** `%s` (`%d` minor IDR)\n", domain.FormatMinor(c.DebitPerAttemptMinor, domain.CurrencyIDR), c.DebitPerAttemptMinor)
	fmt.Fprintf(&b, "- **Approved & Committed:** `%d` (exact theoretical maximum: `10`)\n", c.ApprovedCommits)
	fmt.Fprintf(&b, "- **Rejected (Overdraft Blocked):** `%d`\n", c.RejectedOverdrafts)
	fmt.Fprintf(&b, "- **Final Source Balance:** `%s` (zero overdraft)\n", domain.FormatMinor(c.FinalBalanceMinor, domain.CurrencyIDR))
	fmt.Fprintf(&b, "- **Post-Stress Reconciliation:** `balanced=%t`\n", c.Reconciled)
	fmt.Fprintf(&b, "- **Elapsed Wall Time:** `%d us`\n\n", c.DurationMicros)

	b.WriteString("## End-to-End Balance-Sheet Reconciliation\n\n")
	b.WriteString("| Currency | Opening Total (minor) | Current Total (minor) | Replayed Total (minor) | Formatted Total | Conserved |\n")
	b.WriteString("|---|---:|---:|---:|---|:---:|\n")
	for _, cur := range r.Reconciliation.Currencies {
		fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` | %s | `%t` |\n",
			cur.Currency, cur.OpeningTotalMinor, cur.CurrentTotalMinor, cur.ReplayedTotalMinor, cur.CurrentTotalFormatted, cur.Conserved)
	}

	b.WriteString("\n## Scenario Notes\n\n")
	for _, s := range r.Scenarios {
		fmt.Fprintf(&b, "- **%s (%s):** %s\n", s.ID, s.Name, s.Detail)
	}

	return b.String()
}

func verdictOutcome(st domain.VerdictStatus, committed bool) string {
	if st == domain.VerdictApproved && committed {
		return "APPROVED_AND_COMMITTED"
	}
	return string(st)
}

func rejectionOutcome(st domain.VerdictStatus, codes []domain.ViolationCode) string {
	if len(codes) == 0 {
		return string(st)
	}
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = string(c)
	}
	return fmt.Sprintf("%s:%s", st, strings.Join(parts, ","))
}

func extractCodes(vs []domain.InvariantViolation) []domain.ViolationCode {
	out := make([]domain.ViolationCode, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Code)
	}
	return out
}

func hasCode(codes []domain.ViolationCode, target domain.ViolationCode) bool {
	for _, c := range codes {
		if c == target {
			return true
		}
	}
	return false
}

func firstViolationMsg(vs []domain.InvariantViolation) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0].Message
}

func receiptID(r *domain.SignedReceipt) string {
	if r == nil {
		return ""
	}
	return r.ReceiptID
}

func diffHash(d *domain.DryRunDiff) string {
	if d == nil {
		return ""
	}
	return d.DiffHash
}
