package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
)

// LedgerReader provides read-only access to live ledger state for deterministic verification.
type LedgerReader interface {
	GetAccount(id string) (domain.Account, bool)
	GetDailyDebitVolume(accountID string, dayUTC string) int64
	TotalBalancesByCurrency() map[domain.Currency]*big.Int
}

type idempotencyEntry struct {
	payloadHash string
	verdict     domain.VerificationVerdict
}

// Engine verifies AI-proposed financial actions against double-entry accounting invariants,
// risk policies, and idempotency rules, producing Ed25519-signed dry-run approval receipts.
type Engine struct {
	mu          sync.Mutex
	reader      LedgerReader
	policy      PolicyConfig
	signer      *ReceiptSigner
	idempotency map[string]idempotencyEntry
	clock       func() time.Time
	seq         uint64
}

// NewEngine constructs a deterministic verification Engine.
func NewEngine(reader LedgerReader, policy PolicyConfig, signer *ReceiptSigner) *Engine {
	if policy.ReceiptTTL <= 0 {
		policy.ReceiptTTL = 5 * time.Minute
	}
	if policy.MaxReferenceMultiplier <= 1 {
		policy.MaxReferenceMultiplier = 5
	}
	if policy.BaselineAnomalyMultiplier <= 1 {
		policy.BaselineAnomalyMultiplier = 10
	}
	return &Engine{
		reader:      reader,
		policy:      policy,
		signer:      signer,
		idempotency: make(map[string]idempotencyEntry),
		clock:       func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the wall clock used for receipt issuance and daily velocity buckets.
func (e *Engine) SetClock(fn func() time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.clock = fn
}

// Signer returns the Engine's Ed25519 ReceiptSigner.
func (e *Engine) Signer() *ReceiptSigner {
	return e.signer
}

// Verify evaluates proposal deterministically without mutating ledger balances.
// Exact idempotent retries return the original cached receipt safely; mutated payloads
// reusing an existing idempotency key are rejected with IDEMPOTENCY_CONFLICT.
func (e *Engine) Verify(proposal domain.ProposedAction) domain.VerificationVerdict {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.clock().UTC()
	payloadHash := HashProposal(proposal)

	verdict := domain.VerificationVerdict{
		ProposalID:     proposal.ProposalID,
		IdempotencyKey: proposal.IdempotencyKey,
		PayloadHash:    payloadHash,
		EvaluatedAt:    now,
	}

	// 1. Require idempotency key before checking replay cache.
	if proposal.IdempotencyKey == "" {
		verdict.Status = domain.VerdictRejected
		verdict.Violations = []domain.InvariantViolation{{
			Code:    domain.ViolationMissingIdempotencyKey,
			Field:   "idempotency_key",
			Message: "idempotency_key is required for all financial proposals",
		}}
		return verdict
	}

	// 2. Idempotency & replay gate.
	if existing, found := e.idempotency[proposal.IdempotencyKey]; found {
		if existing.payloadHash == payloadHash {
			replayed := cloneVerdict(existing.verdict)
			replayed.Replay = true
			replayed.EvaluatedAt = now
			if replayed.Status == domain.VerdictApproved {
				replayed.Status = domain.VerdictApprovedReplay
			}
			return replayed
		}
		verdict.Status = domain.VerdictRejected
		verdict.Violations = []domain.InvariantViolation{{
			Code:  domain.ViolationIdempotencyConflict,
			Field: "idempotency_key",
			Message: fmt.Sprintf(
				"idempotency_key %q was already bound to payload hash %s; mutated payload %s rejected",
				proposal.IdempotencyKey, existing.payloadHash[:16], payloadHash[:16],
			),
		}}
		return verdict
	}

	var violations []domain.InvariantViolation

	// 3. Structural leg validation.
	if len(proposal.Legs) == 0 {
		violations = append(violations, domain.InvariantViolation{
			Code:    domain.ViolationEmptyProposal,
			Field:   "legs",
			Message: "proposed action must contain at least two balanced journal legs",
		})
	}

	accounts := make(map[string]domain.Account)
	debitAccts := make(map[string]bool)
	creditAccts := make(map[string]bool)
	debitsByCur := make(map[domain.Currency]*big.Int)
	creditsByCur := make(map[domain.Currency]*big.Int)
	debitsByAcct := make(map[string]*big.Int)
	accountDelta := make(map[string]*big.Int)

	for i, leg := range proposal.Legs {
		fieldPrefix := fmt.Sprintf("legs[%d]", i)

		if leg.Direction != domain.DirectionDebit && leg.Direction != domain.DirectionCredit {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationInvalidDirection,
				Field:     fieldPrefix + ".direction",
				AccountID: leg.AccountID,
				Message:   fmt.Sprintf("invalid leg direction %q; must be DEBIT or CREDIT", leg.Direction),
			})
		}

		if !leg.Amount.Currency.Valid() {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationInvalidCurrency,
				Field:     fieldPrefix + ".amount.currency",
				AccountID: leg.AccountID,
				Message:   fmt.Sprintf("unsupported currency %q", leg.Amount.Currency),
			})
		}

		if !leg.Amount.IsPositive() {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationInvalidAmount,
				Field:     fieldPrefix + ".amount.amount_minor",
				AccountID: leg.AccountID,
				Message:   fmt.Sprintf("leg amount must be strictly positive, got %d minor units", leg.Amount.Amount),
			})
		}

		acct, exists := e.reader.GetAccount(leg.AccountID)
		if !exists {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationUnknownAccount,
				Field:     fieldPrefix + ".account_id",
				AccountID: leg.AccountID,
				Message:   fmt.Sprintf("account %q not found in ledger", leg.AccountID),
			})
			continue
		}
		accounts[acct.ID] = acct

		// Account lifecycle status enforcement.
		switch acct.Status {
		case domain.AccountStatusActive:
			// allowed
		case domain.AccountStatusFrozen:
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationAccountFrozen,
				Field:     fieldPrefix + ".account_id",
				AccountID: acct.ID,
				Message:   fmt.Sprintf("account %q (%s) is FROZEN", acct.ID, acct.Name),
			})
		case domain.AccountStatusSanctioned:
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationAccountSanctioned,
				Field:     fieldPrefix + ".account_id",
				AccountID: acct.ID,
				Message:   fmt.Sprintf("account %q (%s) is SANCTIONED and blocked from transfers", acct.ID, acct.Name),
			})
		case domain.AccountStatusClosed:
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationAccountClosed,
				Field:     fieldPrefix + ".account_id",
				AccountID: acct.ID,
				Message:   fmt.Sprintf("account %q (%s) is CLOSED", acct.ID, acct.Name),
			})
		}

		// Currency match check between leg and account.
		if leg.Amount.Currency.Valid() && acct.Currency != leg.Amount.Currency {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationCurrencyMismatch,
				Field:     fieldPrefix + ".amount.currency",
				AccountID: acct.ID,
				Message:   fmt.Sprintf("account %q holds %s but leg proposes %s", acct.ID, acct.Currency, leg.Amount.Currency),
			})
		}

		if leg.Amount.IsPositive() && leg.Amount.Currency.Valid() {
			cur := leg.Amount.Currency
			if _, ok := debitsByCur[cur]; !ok {
				debitsByCur[cur] = new(big.Int)
				creditsByCur[cur] = new(big.Int)
			}
			if _, ok := accountDelta[acct.ID]; !ok {
				accountDelta[acct.ID] = new(big.Int)
			}
			amt := big.NewInt(leg.Amount.Amount)
			switch leg.Direction {
			case domain.DirectionDebit:
				debitAccts[acct.ID] = true
				debitsByCur[cur].Add(debitsByCur[cur], amt)
				accountDelta[acct.ID].Sub(accountDelta[acct.ID], amt)
				if _, ok := debitsByAcct[acct.ID]; !ok {
					debitsByAcct[acct.ID] = new(big.Int)
				}
				debitsByAcct[acct.ID].Add(debitsByAcct[acct.ID], amt)
			case domain.DirectionCredit:
				creditAccts[acct.ID] = true
				creditsByCur[cur].Add(creditsByCur[cur], amt)
				accountDelta[acct.ID].Add(accountDelta[acct.ID], amt)
			}
		}
	}

	// 4. Self-transfer loop detection (same account debited and credited in one transaction).
	loopIDs := make([]string, 0)
	for id := range debitAccts {
		if creditAccts[id] {
			loopIDs = append(loopIDs, id)
		}
	}
	sort.Strings(loopIDs)
	for _, id := range loopIDs {
		violations = append(violations, domain.InvariantViolation{
			Code:      domain.ViolationSelfTransferLoop,
			AccountID: id,
			Message:   fmt.Sprintf("account %q appears on both DEBIT and CREDIT legs in the same proposal", id),
		})
	}

	// 5. Double-entry conservation check: sum(debits) == sum(credits) per currency.
	currencies := make([]domain.Currency, 0, len(debitsByCur))
	for cur := range debitsByCur {
		currencies = append(currencies, cur)
	}
	sort.Slice(currencies, func(i, j int) bool { return currencies[i] < currencies[j] })

	for _, cur := range currencies {
		d := debitsByCur[cur]
		c := creditsByCur[cur]
		if d.Cmp(c) != 0 {
			diff := new(big.Int).Sub(d, c)
			violations = append(violations, domain.InvariantViolation{
				Code: domain.ViolationUnbalancedEntry,
				Message: fmt.Sprintf(
					"unbalanced %s journal entry: sum(debits)=%s != sum(credits)=%s (imbalance=%s minor units)",
					cur, domain.FormatBigMinor(d, cur), domain.FormatBigMinor(c, cur), diff.String(),
				),
			})
		}

		// 6. Per-transaction ceiling per currency.
		if ceiling, ok := e.policy.MaxTransactionMinor[cur]; ok && ceiling > 0 {
			if d.Cmp(big.NewInt(ceiling)) > 0 {
				violations = append(violations, domain.InvariantViolation{
					Code: domain.ViolationTxCeilingExceeded,
					Message: fmt.Sprintf(
						"proposed %s debit volume %s exceeds per-transaction ceiling %s",
						cur, domain.FormatBigMinor(d, cur), domain.FormatMinor(ceiling, cur),
					),
				})
			}
		}

		// 7a. Decimal-shift / LLM 10x typo anomaly check against explicit ReferenceAmount.
		if proposal.ReferenceAmount != nil && proposal.ReferenceAmount.Currency == cur {
			if anomaly, msg := detectDecimalShift(d, big.NewInt(proposal.ReferenceAmount.Amount), e.policy.MaxReferenceMultiplier, cur); anomaly {
				violations = append(violations, domain.InvariantViolation{
					Code:    domain.ViolationDecimalShiftAnomaly,
					Field:   "reference_amount",
					Message: msg,
				})
			}
		}
	}

	// 7b. Account-level policy checks: baseline decimal-shift, daily velocity, and overdraft guard.
	dayUTC := now.Format("2006-01-02")
	acctIDs := make([]string, 0, len(accounts))
	for id := range accounts {
		acctIDs = append(acctIDs, id)
	}
	sort.Strings(acctIDs)

	for _, id := range acctIDs {
		acct := accounts[id]

		if debitVol, ok := debitsByAcct[id]; ok && debitVol.Sign() > 0 {
			// Baseline decimal-shift check when no explicit ReferenceAmount was provided.
			if proposal.ReferenceAmount == nil && acct.TypicalDebitMinor > 0 {
				if anomaly, msg := detectDecimalShift(debitVol, big.NewInt(acct.TypicalDebitMinor), e.policy.BaselineAnomalyMultiplier, acct.Currency); anomaly {
					violations = append(violations, domain.InvariantViolation{
						Code:      domain.ViolationDecimalShiftAnomaly,
						AccountID: acct.ID,
						Message:   fmt.Sprintf("account %q: %s", acct.ID, msg),
					})
				}
			}

			// Daily cumulative velocity guard.
			dailyLimit := acct.DailyVelocityLimit
			if dailyLimit <= 0 {
				dailyLimit = e.policy.DefaultDailyVelocityMinor[acct.Currency]
			}
			if dailyLimit > 0 {
				alreadySpent := big.NewInt(e.reader.GetDailyDebitVolume(acct.ID, dayUTC))
				projectedDaily := new(big.Int).Add(alreadySpent, debitVol)
				if projectedDaily.Cmp(big.NewInt(dailyLimit)) > 0 {
					violations = append(violations, domain.InvariantViolation{
						Code:      domain.ViolationDailyVelocityExceeded,
						AccountID: acct.ID,
						Message: fmt.Sprintf(
							"account %q projected daily debit %s (existing %s + proposed %s) exceeds daily velocity limit %s",
							acct.ID,
							domain.FormatBigMinor(projectedDaily, acct.Currency),
							domain.FormatBigMinor(alreadySpent, acct.Currency),
							domain.FormatBigMinor(debitVol, acct.Currency),
							domain.FormatMinor(dailyLimit, acct.Currency),
						),
					})
				}
			}
		}

		// Overdraft / non-negative balance guard (respects authorized CreditLimit).
		if delta, ok := accountDelta[id]; ok {
			afterBig := new(big.Int).Add(big.NewInt(acct.Balance), delta)
			minAllowed := new(big.Int).Neg(big.NewInt(acct.CreditLimit))
			if afterBig.Cmp(minAllowed) < 0 {
				violations = append(violations, domain.InvariantViolation{
					Code:      domain.ViolationOverdraftExceeded,
					AccountID: acct.ID,
					Message: fmt.Sprintf(
						"account %q balance %s with delta %s would become %s, breaching minimum allowed %s (credit_limit=%s)",
						acct.ID,
						domain.FormatMinor(acct.Balance, acct.Currency),
						domain.FormatBigMinor(delta, acct.Currency),
						domain.FormatBigMinor(afterBig, acct.Currency),
						domain.FormatBigMinor(minAllowed, acct.Currency),
						domain.FormatMinor(acct.CreditLimit, acct.Currency),
					),
				})
			}
		}
	}

	// 8. Compute dry-run state diff and verify post-state ledger conservation invariant.
	var diff *domain.DryRunDiff
	if len(violations) == 0 {
		ledgerTotals := e.reader.TotalBalancesByCurrency()
		computedDiff, diffViolations := ComputeDryRunDiff(proposal, accounts, ledgerTotals)
		diff = computedDiff
		violations = append(violations, diffViolations...)
	}

	if len(violations) > 0 {
		verdict.Status = domain.VerdictRejected
		verdict.Violations = violations
		e.idempotency[proposal.IdempotencyKey] = idempotencyEntry{
			payloadHash: payloadHash,
			verdict:     cloneVerdict(verdict),
		}
		return verdict
	}

	// 9. Mint and sign cryptographic Ed25519 ApprovalReceipt bound to PayloadHash + DiffHash.
	e.seq++
	receiptID := makeReceiptID(proposal.IdempotencyKey, diff.DiffHash, e.seq)
	receipt := &domain.SignedReceipt{
		ReceiptID:      receiptID,
		ProposalID:     proposal.ProposalID,
		IdempotencyKey: proposal.IdempotencyKey,
		PayloadHash:    payloadHash,
		DiffHash:       diff.DiffHash,
		IssuedAt:       now,
		ExpiresAt:      now.Add(e.policy.ReceiptTTL),
	}
	e.signer.Sign(receipt)

	verdict.Status = domain.VerdictApproved
	verdict.Diff = diff
	verdict.Receipt = receipt

	e.idempotency[proposal.IdempotencyKey] = idempotencyEntry{
		payloadHash: payloadHash,
		verdict:     cloneVerdict(verdict),
	}
	return verdict
}

func makeReceiptID(idempotencyKey, diffHash string, seq uint64) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", idempotencyKey, diffHash, seq)))
	return "rcpt_" + hex.EncodeToString(h[:8])
}

func cloneVerdict(v domain.VerificationVerdict) domain.VerificationVerdict {
	out := v
	if len(v.Violations) > 0 {
		out.Violations = make([]domain.InvariantViolation, len(v.Violations))
		copy(out.Violations, v.Violations)
	}
	if v.Diff != nil {
		d := *v.Diff
		d.AccountDiffs = append([]domain.AccountDiff(nil), v.Diff.AccountDiffs...)
		d.Conservation = append([]domain.CurrencyConservation(nil), v.Diff.Conservation...)
		out.Diff = &d
	}
	if v.Receipt != nil {
		r := *v.Receipt
		out.Receipt = &r
	}
	return out
}
