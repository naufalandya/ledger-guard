package ledger_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

func setupLedgerPair(t testing.TB, startBalance int64) (*ledger.Store, *verifier.Engine, *verifier.ReceiptSigner) {
	t.Helper()
	store := ledger.NewStore()
	if err := store.CreateAccount(domain.Account{
		ID:                 "acct_src",
		Name:               "Source Wallet",
		Type:               domain.AccountTypeAsset,
		Currency:           domain.CurrencyIDR,
		Balance:            startBalance,
		CreditLimit:        0,
		DailyVelocityLimit: 100_000_000_000,
		Status:             domain.AccountStatusActive,
	}); err != nil {
		t.Fatalf("CreateAccount src: %v", err)
	}
	if err := store.CreateAccount(domain.Account{
		ID:                 "acct_dst",
		Name:               "Destination Wallet",
		Type:               domain.AccountTypeLiability,
		Currency:           domain.CurrencyIDR,
		Balance:            0,
		CreditLimit:        0,
		DailyVelocityLimit: 100_000_000_000,
		Status:             domain.AccountStatusActive,
	}); err != nil {
		t.Fatalf("CreateAccount dst: %v", err)
	}

	seed := sha256.Sum256([]byte("ledger-store-test-seed"))
	signer, err := verifier.NewReceiptSignerFromSeed("store-test-key", seed[:])
	if err != nil {
		t.Fatalf("NewReceiptSignerFromSeed: %v", err)
	}
	engine := verifier.NewEngine(store, verifier.DefaultPolicyConfig(), signer)
	return store, engine, signer
}

func TestCommitRejectsTamperedAndExpiredReceipts(t *testing.T) {
	store, engine, signer := setupLedgerPair(t, 500_000_000)
	baseTime := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return baseTime })
	store.SetClock(func() time.Time { return baseTime })

	prop := domain.ProposedAction{
		ProposalID:     "prop_commit_1",
		IdempotencyKey: "idem_commit_1",
		AgentID:        "agent-ap",
		Legs: []domain.JournalLeg{
			{AccountID: "acct_src", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_dst", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100_000_000, Currency: domain.CurrencyIDR}},
		},
	}
	verdict := engine.Verify(prop)
	if verdict.Status != domain.VerdictApproved {
		t.Fatalf("expected APPROVED, got %s", verdict.Status)
	}

	// 1. Tamper proposal amount by 1 rupiah (+100 minor) before Commit -> rejected.
	tampered := prop
	tampered.Legs = append([]domain.JournalLeg(nil), prop.Legs...)
	tampered.Legs[0].Amount.Amount += 100
	tampered.Legs[1].Amount.Amount += 100
	_, _, err := store.Commit(tampered, *verdict.Receipt, signer.PublicKey())
	assertCommitCode(t, err, domain.ViolationReceiptStateMismatch)

	// 2. Tamper signature hex -> rejected with INVALID_SIGNATURE.
	badSig := *verdict.Receipt
	badSig.Signature = "00" + badSig.Signature[2:]
	_, _, err = store.Commit(prop, badSig, signer.PublicKey())
	assertCommitCode(t, err, domain.ViolationInvalidSignature)

	// 3. Advance clock beyond TTL -> rejected with RECEIPT_EXPIRED.
	store.SetClock(func() time.Time { return baseTime.Add(10 * time.Minute) })
	_, _, err = store.Commit(prop, *verdict.Receipt, signer.PublicKey())
	assertCommitCode(t, err, domain.ViolationReceiptExpired)

	// 4. Restore clock -> valid commit succeeds; second identical commit replays safely.
	store.SetClock(func() time.Time { return baseTime.Add(1 * time.Minute) })
	entry1, replayed1, err := store.Commit(prop, *verdict.Receipt, signer.PublicKey())
	if err != nil || replayed1 {
		t.Fatalf("valid commit failed: err=%v replayed=%t", err, replayed1)
	}
	entry2, replayed2, err := store.Commit(prop, *verdict.Receipt, signer.PublicKey())
	if err != nil || !replayed2 || entry2.ID != entry1.ID {
		t.Fatalf("idempotent commit replay failed: err=%v replayed=%t id=%s", err, replayed2, entry2.ID)
	}

	// Verify exact balance (debited once, not twice) and reconciliation.
	src, _ := store.GetAccount("acct_src")
	if src.Balance != 400_000_000 {
		t.Fatalf("src balance = %d, want 400000000", src.Balance)
	}
	rec := store.Reconcile()
	if !rec.Balanced || rec.EntryCount != 1 {
		t.Fatalf("reconciliation failed: %+v", rec)
	}
}

func TestConcurrentDebitRaceSafety100Goroutines(t *testing.T) {
	// 100 concurrent goroutines each attempt to debit Rp 100.000,00 from a Rp 1.000.000,00 balance.
	// Exact theoretical bound: 10 succeed, 90 rejected, final balance == 0, reconciliation balanced.
	const (
		goroutines   = 100
		startBalance = int64(100_000_000) // Rp 1.000.000,00
		debitAmount  = int64(10_000_000)  // Rp 100.000,00
	)
	store, engine, _ := setupLedgerPair(t, startBalance)

	var approved atomic.Int64
	var rejected atomic.Int64
	var wg sync.WaitGroup
	gate := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			prop := domain.ProposedAction{
				ProposalID:     fmt.Sprintf("conc_prop_%03d", idx),
				IdempotencyKey: fmt.Sprintf("conc_idem_%03d", idx),
				AgentID:        "agent-worker",
				Legs: []domain.JournalLeg{
					{AccountID: "acct_src", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: debitAmount, Currency: domain.CurrencyIDR}},
					{AccountID: "acct_dst", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: debitAmount, Currency: domain.CurrencyIDR}},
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

	close(gate)
	wg.Wait()

	if approved.Load() != 10 {
		t.Fatalf("approved commits = %d, want exact 10", approved.Load())
	}
	if rejected.Load() != 90 {
		t.Fatalf("rejected overdrafts = %d, want exact 90", rejected.Load())
	}

	src, _ := store.GetAccount("acct_src")
	dst, _ := store.GetAccount("acct_dst")
	if src.Balance != 0 {
		t.Fatalf("src final balance = %d, want 0 (zero overdraft)", src.Balance)
	}
	if dst.Balance != startBalance {
		t.Fatalf("dst final balance = %d, want %d", dst.Balance, startBalance)
	}

	rec := store.Reconcile()
	if !rec.Balanced {
		t.Fatalf("reconciliation failed after 100-goroutine stress: %+v", rec)
	}
}

func TestConcurrentTwoPhaseTOCTOUProtection(t *testing.T) {
	// 100 goroutines concurrently call Verify() then Commit() without external coordination.
	// State-hash binding (DiffHash) guarantees zero overdraft and exact ledger conservation.
	const (
		goroutines   = 100
		startBalance = int64(100_000_000)
		debitAmount  = int64(25_000_000) // at most 4 can ever fit
	)
	store, engine, signer := setupLedgerPair(t, startBalance)

	var committed atomic.Int64
	var wg sync.WaitGroup
	gate := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			prop := domain.ProposedAction{
				ProposalID:     fmt.Sprintf("toctou_prop_%03d", idx),
				IdempotencyKey: fmt.Sprintf("toctou_idem_%03d", idx),
				AgentID:        "agent-worker",
				Legs: []domain.JournalLeg{
					{AccountID: "acct_src", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: debitAmount, Currency: domain.CurrencyIDR}},
					{AccountID: "acct_dst", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: debitAmount, Currency: domain.CurrencyIDR}},
				},
			}
			v := engine.Verify(prop)
			if v.Status == domain.VerdictApproved && v.Receipt != nil {
				if _, replayed, err := store.Commit(prop, *v.Receipt, signer.PublicKey()); err == nil && !replayed {
					committed.Add(1)
				}
			}
		}(i)
	}

	close(gate)
	wg.Wait()

	if committed.Load() < 1 || committed.Load() > 4 {
		t.Fatalf("committed count = %d, expected between 1 and 4", committed.Load())
	}
	src, _ := store.GetAccount("acct_src")
	if src.Balance < 0 {
		t.Fatalf("TOCTOU overdraft occurred: balance = %d", src.Balance)
	}
	rec := store.Reconcile()
	if !rec.Balanced {
		t.Fatalf("reconciliation failed after TOCTOU test: %+v", rec)
	}
}

func BenchmarkVerifyAndCommit(b *testing.B) {
	store, engine, _ := setupLedgerPair(b, 9_000_000_000_000_000) // Rp 90 trillion
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		prop := domain.ProposedAction{
			ProposalID:     fmt.Sprintf("bvc_%d", i),
			IdempotencyKey: fmt.Sprintf("bvc_idem_%d", i),
			AgentID:        "agent-bench",
			Legs: []domain.JournalLeg{
				{AccountID: "acct_src", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 100, Currency: domain.CurrencyIDR}},
				{AccountID: "acct_dst", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 100, Currency: domain.CurrencyIDR}},
			},
		}
		_, entry, err := store.VerifyAndCommit(engine, prop)
		if err != nil || entry == nil {
			b.Fatalf("VerifyAndCommit failed at %d: %v", i, err)
		}
	}
}

func assertCommitCode(t *testing.T, err error, want domain.ViolationCode) {
	t.Helper()
	var ce *ledger.CommitError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ledger.CommitError(%s), got %v", want, err)
	}
	if ce.Code != want {
		t.Fatalf("CommitError.Code = %s, want %s (%s)", ce.Code, want, ce.Message)
	}
}
