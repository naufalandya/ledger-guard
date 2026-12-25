package verifier_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

func setupTestEnv(t testing.TB) (*ledger.Store, *verifier.Engine, *verifier.ReceiptSigner) {
	t.Helper()
	store := ledger.NewStore()
	seedAccounts := []domain.Account{
		{
			ID:                 "acct_pool_idr",
			Name:               "Settlement Pool",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyIDR,
			Balance:            10_000_000_000, // Rp 100.000.000,00
			CreditLimit:        0,
			DailyVelocityLimit: 5_000_000_000, // Rp 50.000.000,00
			TypicalDebitMinor:  100_000_000,   // Rp 1.000.000,00
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_credit_line_idr",
			Name:               "Authorized Credit Line",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            100_000_000, // Rp 1.000.000,00
			CreditLimit:        500_000_000, // Rp 5.000.000,00 overdraft facility
			DailyVelocityLimit: 2_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_merchant_idr",
			Name:               "Merchant Operating",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_fee_idr",
			Name:               "Platform Fee",
			Type:               domain.AccountTypeRevenue,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_tax_idr",
			Name:               "PPN Tax Escrow",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyIDR,
			Balance:            0,
			DailyVelocityLimit: 5_000_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:       "acct_frozen_idr",
			Name:     "Frozen Account",
			Type:     domain.AccountTypeLiability,
			Currency: domain.CurrencyIDR,
			Balance:  500_000_000,
			Status:   domain.AccountStatusFrozen,
		},
		{
			ID:       "acct_sanctioned_idr",
			Name:     "Sanctioned Entity",
			Type:     domain.AccountTypeLiability,
			Currency: domain.CurrencyIDR,
			Balance:  0,
			Status:   domain.AccountStatusSanctioned,
		},
		{
			ID:                 "acct_usd_a",
			Name:               "USD Desk A",
			Type:               domain.AccountTypeAsset,
			Currency:           domain.CurrencyUSD,
			Balance:            1_000_000, // $10,000.00
			DailyVelocityLimit: 1_000_000,
			Status:             domain.AccountStatusActive,
		},
		{
			ID:                 "acct_usd_b",
			Name:               "USD Desk B",
			Type:               domain.AccountTypeLiability,
			Currency:           domain.CurrencyUSD,
			Balance:            0,
			DailyVelocityLimit: 1_000_000,
			Status:             domain.AccountStatusActive,
		},
	}
	for _, a := range seedAccounts {
		if err := store.CreateAccount(a); err != nil {
			t.Fatalf("CreateAccount(%s): %v", a.ID, err)
		}
	}

	seed := sha256.Sum256([]byte("verifier-test-seed"))
	signer, err := verifier.NewReceiptSignerFromSeed("test-key-01", seed[:])
	if err != nil {
		t.Fatalf("NewReceiptSignerFromSeed: %v", err)
	}
	engine := verifier.NewEngine(store, verifier.DefaultPolicyConfig(), signer)
	fixedNow := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return fixedNow })
	store.SetClock(func() time.Time { return fixedNow })
	return store, engine, signer
}

func TestMultiLegDoubleEntryConservationAndMultiCurrency(t *testing.T) {
	_, engine, signer := setupTestEnv(t)

	// 4-leg IDR split + 2-leg USD clearing in a single atomic FX-settled proposal.
	proposal := domain.ProposedAction{
		ProposalID:      "prop_multi_leg",
		IdempotencyKey:  "idem_multi_leg_001",
		AgentID:         "agent-settlement",
		Description:     "4-leg IDR split + 2-leg USD settlement",
		ReferenceAmount: &domain.Money{Amount: 500_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 500_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 435_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_fee_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 10_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_tax_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 55_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_usd_a", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 25_000, Currency: domain.CurrencyUSD}},
			{AccountID: "acct_usd_b", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 25_000, Currency: domain.CurrencyUSD}},
		},
	}

	verdict := engine.Verify(proposal)
	if verdict.Status != domain.VerdictApproved {
		t.Fatalf("expected APPROVED, got %s (violations=%+v)", verdict.Status, verdict.Violations)
	}
	if verdict.Diff == nil || verdict.Receipt == nil {
		t.Fatalf("expected non-nil diff and receipt")
	}
	if len(verdict.Diff.Conservation) != 2 {
		t.Fatalf("expected 2 currency conservation proofs, got %d", len(verdict.Diff.Conservation))
	}
	for _, c := range verdict.Diff.Conservation {
		if !c.Conserved || c.LedgerSumBefore != c.LedgerSumAfter {
			t.Fatalf("conservation failed for %s: %+v", c.Currency, c)
		}
	}
	if err := verifier.VerifyReceiptAgainstDiff(*verdict.Receipt, *verdict.Diff, signer.PublicKey()); err != nil {
		t.Fatalf("VerifyReceiptAgainstDiff failed: %v", err)
	}
}

func TestUnbalancedEntryRejectedByOneSen(t *testing.T) {
	_, engine, _ := setupTestEnv(t)

	prop := domain.ProposedAction{
		ProposalID:     "prop_unbalanced",
		IdempotencyKey: "idem_unbalanced_1sen",
		AgentID:        "agent-ap",
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 99_999_999, Currency: domain.CurrencyIDR}},
		},
	}
	verdict := engine.Verify(prop)
	if verdict.Status != domain.VerdictRejected {
		t.Fatalf("expected REJECTED, got %s", verdict.Status)
	}
	assertHasViolation(t, verdict.Violations, domain.ViolationUnbalancedEntry)
}

func TestDecimalShiftLLMAnomalyGuard(t *testing.T) {
	_, engine, _ := setupTestEnv(t)

	cases := []struct {
		name     string
		idem     string
		ref      *domain.Money
		proposed int64
		wantFail bool
	}{
		{
			name:     "exact 10x extra-zero typo against ReferenceAmount",
			idem:     "idem_shift_10x",
			ref:      &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			proposed: 1_000_000_000,
			wantFail: true,
		},
		{
			name:     "exact 1/10x dropped-zero typo against ReferenceAmount",
			idem:     "idem_shift_01x",
			ref:      &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			proposed: 10_000_000,
			wantFail: true,
		},
		{
			name:     "10x anomaly against account TypicalDebitMinor when ReferenceAmount omitted",
			idem:     "idem_shift_baseline",
			ref:      nil,
			proposed: 1_000_000_000, // TypicalDebitMinor is 100_000_000 -> exact 10x
			wantFail: true,
		},
		{
			name:     "normal invoice within reference bound",
			idem:     "idem_shift_ok",
			ref:      &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			proposed: 105_000_000,
			wantFail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prop := domain.ProposedAction{
				ProposalID:      "prop_" + tc.idem,
				IdempotencyKey:  tc.idem,
				AgentID:         "agent-ap",
				ReferenceAmount: tc.ref,
				Legs: []domain.JournalLeg{
					{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: tc.proposed, Currency: domain.CurrencyIDR}},
					{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: tc.proposed, Currency: domain.CurrencyIDR}},
				},
			}
			v := engine.Verify(prop)
			if tc.wantFail {
				if v.Status != domain.VerdictRejected {
					t.Fatalf("expected REJECTED, got %s", v.Status)
				}
				assertHasViolation(t, v.Violations, domain.ViolationDecimalShiftAnomaly)
			} else if v.Status != domain.VerdictApproved {
				t.Fatalf("expected APPROVED, got %s (%+v)", v.Status, v.Violations)
			}
		})
	}
}

func TestIdempotentReplaySafeVsMutatedKeyAttackBlocked(t *testing.T) {
	_, engine, _ := setupTestEnv(t)

	original := domain.ProposedAction{
		ProposalID:      "prop_orig",
		IdempotencyKey:  "idem_retry_001",
		AgentID:         "agent-payout",
		ReferenceAmount: &domain.Money{Amount: 50_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 50_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 50_000_000, Currency: domain.CurrencyIDR}},
		},
	}

	v1 := engine.Verify(original)
	if v1.Status != domain.VerdictApproved || v1.Replay {
		t.Fatalf("first verify expected APPROVED non-replay, got status=%s replay=%t", v1.Status, v1.Replay)
	}

	// Safe retry: same IdempotencyKey, same economic payload, new ProposalID.
	retry := original
	retry.ProposalID = "prop_orig_retry"
	v2 := engine.Verify(retry)
	if v2.Status != domain.VerdictApprovedReplay || !v2.Replay {
		t.Fatalf("retry expected APPROVED_REPLAY replay=true, got status=%s replay=%t", v2.Status, v2.Replay)
	}
	if v2.Receipt.ReceiptID != v1.Receipt.ReceiptID || v2.Receipt.Signature != v1.Receipt.Signature {
		t.Fatalf("replayed receipt did not match original receipt")
	}

	// Mutated attack: same IdempotencyKey, swapped destination account.
	mutatedDest := original
	mutatedDest.Legs = append([]domain.JournalLeg(nil), original.Legs...)
	mutatedDest.Legs[1].AccountID = "acct_fee_idr"
	v3 := engine.Verify(mutatedDest)
	if v3.Status != domain.VerdictRejected {
		t.Fatalf("mutated destination replay must be REJECTED, got %s", v3.Status)
	}
	assertHasViolation(t, v3.Violations, domain.ViolationIdempotencyConflict)

	// Mutated attack: same IdempotencyKey, amount altered by 1 sen.
	mutatedAmt := original
	mutatedAmt.Legs = append([]domain.JournalLeg(nil), original.Legs...)
	mutatedAmt.Legs[0].Amount.Amount += 1
	mutatedAmt.Legs[1].Amount.Amount += 1
	v4 := engine.Verify(mutatedAmt)
	if v4.Status != domain.VerdictRejected {
		t.Fatalf("mutated amount replay must be REJECTED, got %s", v4.Status)
	}
	assertHasViolation(t, v4.Violations, domain.ViolationIdempotencyConflict)
}

func TestAuthorizedCreditLineVsOverdraftAndAccountStatuses(t *testing.T) {
	_, engine, _ := setupTestEnv(t)

	// Credit line account has Rp 1M balance + Rp 5M credit limit = Rp 6M spendable.
	// Debit Rp 4M -> resulting balance -Rp 3M (within -Rp 5M limit) -> APPROVED.
	withinCredit := domain.ProposedAction{
		ProposalID:      "prop_credit_ok",
		IdempotencyKey:  "idem_credit_ok",
		AgentID:         "agent-treasury",
		ReferenceAmount: &domain.Money{Amount: 400_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_credit_line_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 400_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 400_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	vOK := engine.Verify(withinCredit)
	if vOK.Status != domain.VerdictApproved {
		t.Fatalf("expected authorized credit line debit APPROVED, got %s (%+v)", vOK.Status, vOK.Violations)
	}

	// Debit Rp 7M -> resulting balance -Rp 6M (breaches -Rp 5M limit) -> OVERDRAFT_EXCEEDED.
	beyondCredit := domain.ProposedAction{
		ProposalID:      "prop_credit_over",
		IdempotencyKey:  "idem_credit_over",
		AgentID:         "agent-treasury",
		ReferenceAmount: &domain.Money{Amount: 700_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_credit_line_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 700_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 700_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	vOver := engine.Verify(beyondCredit)
	assertHasViolation(t, vOver.Violations, domain.ViolationOverdraftExceeded)

	// Frozen account blocked.
	frozenProp := domain.ProposedAction{
		ProposalID:     "prop_frozen",
		IdempotencyKey: "idem_frozen",
		AgentID:        "agent-ap",
		Legs: []domain.JournalLeg{
			{AccountID: "acct_frozen_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 10_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 10_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	assertHasViolation(t, engine.Verify(frozenProp).Violations, domain.ViolationAccountFrozen)

	// Sanctioned account blocked.
	sanctionedProp := domain.ProposedAction{
		ProposalID:     "prop_sanctioned",
		IdempotencyKey: "idem_sanctioned",
		AgentID:        "agent-ap",
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 10_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_sanctioned_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 10_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	assertHasViolation(t, engine.Verify(sanctionedProp).Violations, domain.ViolationAccountSanctioned)
}

func TestEd25519ReceiptTamperByOneRupiahInvalidatesSignatureOrDiff(t *testing.T) {
	_, engine, signer := setupTestEnv(t)

	prop := domain.ProposedAction{
		ProposalID:      "prop_sign_tamper",
		IdempotencyKey:  "idem_sign_tamper",
		AgentID:         "agent-ap",
		ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	v := engine.Verify(prop)
	if v.Status != domain.VerdictApproved {
		t.Fatalf("expected APPROVED, got %s", v.Status)
	}

	// 1. Altering 1 rupiah (+100 minor units) in the diff must fail VerifyReceiptAgainstDiff.
	tamperedDiff := *v.Diff
	tamperedDiff.AccountDiffs = append([]domain.AccountDiff(nil), v.Diff.AccountDiffs...)
	tamperedDiff.AccountDiffs[0].AfterMinor += 100
	if err := verifier.VerifyReceiptAgainstDiff(*v.Receipt, tamperedDiff, signer.PublicKey()); !errors.Is(err, verifier.ErrDiffHashMismatch) {
		t.Fatalf("expected ErrDiffHashMismatch when diff altered by 1 rupiah, got %v", err)
	}

	// 2. Recomputing DiffHash on tampered diff and swapping it into receipt must fail Ed25519 signature!
	tamperedReceipt := *v.Receipt
	tamperedReceipt.DiffHash = verifier.HashDiff(tamperedDiff)
	if err := verifier.VerifyReceipt(tamperedReceipt, signer.PublicKey()); !errors.Is(err, verifier.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature after receipt DiffHash tamper, got %v", err)
	}

	// 3. Verifying against a different keypair must fail ErrKeyMismatch.
	otherSigner, _ := verifier.NewReceiptSigner("other-key")
	if err := verifier.VerifyReceipt(*v.Receipt, otherSigner.PublicKey()); !errors.Is(err, verifier.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch with foreign public key, got %v", err)
	}
}

func BenchmarkVerifyMultiLegIDR(b *testing.B) {
	_, engine, _ := setupTestEnv(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		prop := domain.ProposedAction{
			ProposalID:      fmt.Sprintf("bench_%d", i),
			IdempotencyKey:  fmt.Sprintf("bench_idem_%d", i),
			AgentID:         "agent-bench",
			ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
			Legs: []domain.JournalLeg{
				{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 87_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_fee_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 2_000_000, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_tax_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 11_000_000, Currency: domain.CurrencyIDR}},
			},
		}
		v := engine.Verify(prop)
		if v.Status != domain.VerdictApproved {
			b.Fatalf("unexpected rejection: %+v", v.Violations)
		}
	}
}

func BenchmarkVerifyIdempotentReplay(b *testing.B) {
	_, engine, _ := setupTestEnv(b)
	prop := domain.ProposedAction{
		ProposalID:      "bench_replay",
		IdempotencyKey:  "bench_replay_key",
		AgentID:         "agent-bench",
		ReferenceAmount: &domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	_ = engine.Verify(prop)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v := engine.Verify(prop)
		if !v.Replay {
			b.Fatalf("expected replay")
		}
	}
}

func assertHasViolation(t *testing.T, vs []domain.InvariantViolation, want domain.ViolationCode) {
	t.Helper()
	for _, v := range vs {
		if v.Code == want {
			return
		}
	}
	t.Fatalf("expected violation %s, got %+v", want, vs)
}
