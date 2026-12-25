package verifier

import (
	"fmt"
	"math/big"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
)

// PolicyConfig defines deterministic financial risk bounds enforced on every AI agent proposal.
// All monetary bounds are expressed in exact int64 minor units (zero float64).
type PolicyConfig struct {
	// MaxTransactionMinor caps total debits per currency in a single proposal.
	MaxTransactionMinor map[domain.Currency]int64
	// DefaultDailyVelocityMinor caps cumulative daily outgoing debits per account
	// when an account does not specify its own DailyVelocityLimit.
	DefaultDailyVelocityMinor map[domain.Currency]int64
	// MaxReferenceMultiplier rejects proposals whose total debit exceeds ReferenceAmount * factor
	// (default: 5x). Classic LLM 10x / 100x extra-zero errors are caught immediately.
	MaxReferenceMultiplier int64
	// BaselineAnomalyMultiplier rejects account debits >= TypicalDebitMinor * factor
	// when no explicit ReferenceAmount is supplied (default: 10x).
	BaselineAnomalyMultiplier int64
	// ReceiptTTL specifies how long an approved Ed25519 receipt remains valid for commit.
	ReceiptTTL time.Duration
}

// DefaultPolicyConfig returns conservative production defaults for IDR, USD, and SGD.
func DefaultPolicyConfig() PolicyConfig {
	return PolicyConfig{
		MaxTransactionMinor: map[domain.Currency]int64{
			domain.CurrencyIDR: 50_000_000_000, // Rp 500.000.000,00
			domain.CurrencyUSD: 5_000_000,      // $50,000.00
			domain.CurrencySGD: 5_000_000,      // S$50,000.00
		},
		DefaultDailyVelocityMinor: map[domain.Currency]int64{
			domain.CurrencyIDR: 100_000_000_000, // Rp 1.000.000.000,00
			domain.CurrencyUSD: 10_000_000,      // $100,000.00
			domain.CurrencySGD: 10_000_000,      // S$100,000.00
		},
		MaxReferenceMultiplier:    5,
		BaselineAnomalyMultiplier: 10,
		ReceiptTTL:                5 * time.Minute,
	}
}

// detectDecimalShift checks whether proposedMinor exhibits a classic LLM decimal-shift error
// (e.g., 10x/100x extra-zero typo, 0.1x/0.01x dropped-zero typo, or extreme deviation
// exceeding maxMultiplier * referenceMinor) using exact arbitrary-precision integer arithmetic.
func detectDecimalShift(proposedMinor, referenceMinor *big.Int, maxMultiplier int64, cur domain.Currency) (bool, string) {
	if proposedMinor == nil || referenceMinor == nil || referenceMinor.Sign() <= 0 || proposedMinor.Sign() <= 0 {
		return false, ""
	}
	if maxMultiplier <= 1 {
		maxMultiplier = 5
	}

	// Exact power-of-10 upward shift check (10x, 100x, 1000x).
	for _, factor := range []int64{10, 100, 1000} {
		scaled := new(big.Int).Mul(referenceMinor, big.NewInt(factor))
		if proposedMinor.Cmp(scaled) == 0 {
			return true, fmt.Sprintf(
				"proposed amount %s is an exact %dx multiple of reference bound %s (suspected LLM extra-zero hallucination)",
				domain.FormatBigMinor(proposedMinor, cur),
				factor,
				domain.FormatBigMinor(referenceMinor, cur),
			)
		}
	}

	// Exact power-of-10 downward shift check (dropped zero: 1/10x, 1/100x).
	for _, factor := range []int64{10, 100} {
		scaled := new(big.Int).Mul(proposedMinor, big.NewInt(factor))
		if referenceMinor.Cmp(scaled) == 0 {
			return true, fmt.Sprintf(
				"proposed amount %s is exactly 1/%dx of reference bound %s (suspected LLM dropped-zero truncation)",
				domain.FormatBigMinor(proposedMinor, cur),
				factor,
				domain.FormatBigMinor(referenceMinor, cur),
			)
		}
	}

	// Upper ratio guard: proposed > reference * maxMultiplier.
	upperBound := new(big.Int).Mul(referenceMinor, big.NewInt(maxMultiplier))
	if proposedMinor.Cmp(upperBound) > 0 {
		approxRatio := new(big.Int).Quo(proposedMinor, referenceMinor)
		return true, fmt.Sprintf(
			"proposed amount %s exceeds %dx reference bound %s (~%sx reference)",
			domain.FormatBigMinor(proposedMinor, cur),
			maxMultiplier,
			domain.FormatBigMinor(referenceMinor, cur),
			approxRatio.String(),
		)
	}

	return false, ""
}
