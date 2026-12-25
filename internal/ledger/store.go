package ledger

import (
	"crypto/ed25519"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

// CommitError represents a deterministic rejection during atomic ledger commit.
type CommitError struct {
	Code    domain.ViolationCode `json:"code"`
	Message string               `json:"message"`
}

func (e *CommitError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Store is a thread-safe, in-memory double-entry ledger that only accepts commits
// accompanied by a valid, non-expired Ed25519 SignedReceipt bound to the live state diff.
type Store struct {
	execMu            sync.Mutex // serializes VerifyAndCommit atomic operations
	mu                sync.RWMutex
	accounts          map[string]domain.Account
	openingBalances   map[string]int64
	openingTotals     map[domain.Currency]*big.Int
	entries           []domain.JournalEntry
	committedByKey    map[string]domain.JournalEntry
	committedReceipts map[string]string
	dailyDebits       map[string]int64
	clock             func() time.Time
}

// NewStore creates an empty double-entry ledger store.
func NewStore() *Store {
	return &Store{
		accounts:          make(map[string]domain.Account),
		openingBalances:   make(map[string]int64),
		openingTotals:     make(map[domain.Currency]*big.Int),
		committedByKey:    make(map[string]domain.JournalEntry),
		committedReceipts: make(map[string]string),
		dailyDebits:       make(map[string]int64),
		clock:             func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the ledger clock used for commit timestamps and expiration checks.
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock = fn
}

// CreateAccount registers a new account and records its opening balance for reconciliation.
func (s *Store) CreateAccount(acct domain.Account) error {
	if acct.ID == "" {
		return fmt.Errorf("account id must not be empty")
	}
	if !acct.Currency.Valid() {
		return fmt.Errorf("%w: %q", domain.ErrInvalidCurrency, acct.Currency)
	}
	if acct.CreditLimit < 0 {
		return fmt.Errorf("credit_limit_minor must be >= 0, got %d", acct.CreditLimit)
	}
	if acct.Status == "" {
		acct.Status = domain.AccountStatusActive
	}
	if acct.Balance < -acct.CreditLimit {
		return fmt.Errorf("opening balance %d breaches credit limit -%d", acct.Balance, acct.CreditLimit)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.accounts[acct.ID]; exists {
		return fmt.Errorf("account %q already exists", acct.ID)
	}
	s.accounts[acct.ID] = acct
	s.openingBalances[acct.ID] = acct.Balance
	if _, ok := s.openingTotals[acct.Currency]; !ok {
		s.openingTotals[acct.Currency] = new(big.Int)
	}
	s.openingTotals[acct.Currency].Add(s.openingTotals[acct.Currency], big.NewInt(acct.Balance))
	return nil
}

// GetAccount implements verifier.LedgerReader.
func (s *Store) GetAccount(id string) (domain.Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	acct, ok := s.accounts[id]
	return acct, ok
}

// ListAccounts returns all ledger accounts deterministically sorted by ID.
func (s *Store) ListAccounts() []domain.Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.accounts))
	for id := range s.accounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]domain.Account, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.accounts[id])
	}
	return out
}

// GetDailyDebitVolume implements verifier.LedgerReader.
func (s *Store) GetDailyDebitVolume(accountID string, dayUTC string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dailyDebits[dailyKey(accountID, dayUTC)]
}

// TotalBalancesByCurrency implements verifier.LedgerReader.
func (s *Store) TotalBalancesByCurrency() map[domain.Currency]*big.Int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.totalBalancesLocked()
}

func (s *Store) totalBalancesLocked() map[domain.Currency]*big.Int {
	totals := make(map[domain.Currency]*big.Int)
	for _, acct := range s.accounts {
		if _, ok := totals[acct.Currency]; !ok {
			totals[acct.Currency] = new(big.Int)
		}
		totals[acct.Currency].Add(totals[acct.Currency], big.NewInt(acct.Balance))
	}
	return totals
}

// ListEntries returns a copy of all committed journal entries in commit order.
func (s *Store) ListEntries() []domain.JournalEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.JournalEntry, len(s.entries))
	for i, e := range s.entries {
		cp := e
		cp.Legs = append([]domain.JournalLeg(nil), e.Legs...)
		out[i] = cp
	}
	return out
}

// Commit atomically applies a verified ProposedAction if and only if its Ed25519 SignedReceipt
// is authentic, unexpired, bound to the exact proposal payload, and matches the live account state diff.
// Returns (entry, replayed, error). Exact idempotent retries return (originalEntry, true, nil).
func (s *Store) Commit(
	proposal domain.ProposedAction,
	receipt domain.SignedReceipt,
	expectedPub ed25519.PublicKey,
) (domain.JournalEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock().UTC()
	payloadHash := verifier.HashProposal(proposal)

	// 1. Idempotent commit replay check.
	if existing, found := s.committedByKey[proposal.IdempotencyKey]; found {
		if existing.PayloadHash == payloadHash {
			cp := existing
			cp.Legs = append([]domain.JournalLeg(nil), existing.Legs...)
			return cp, true, nil
		}
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationIdempotencyConflict,
			Message: fmt.Sprintf("idempotency_key %q was already committed with a different payload", proposal.IdempotencyKey),
		}
	}

	// 2. Prevent receipt replay across different idempotency keys.
	if existingEntryID, used := s.committedReceipts[receipt.ReceiptID]; used {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationReceiptAlreadyUsed,
			Message: fmt.Sprintf("receipt %q was already committed as entry %q", receipt.ReceiptID, existingEntryID),
		}
	}

	// 3. Cryptographic Ed25519 signature verification.
	if err := verifier.VerifyReceipt(receipt, expectedPub); err != nil {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationInvalidSignature,
			Message: fmt.Sprintf("receipt signature verification failed: %v", err),
		}
	}

	// 4. Receipt TTL enforcement.
	if now.After(receipt.ExpiresAt.UTC()) {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationReceiptExpired,
			Message: fmt.Sprintf("receipt %q expired at %s (now=%s)", receipt.ReceiptID, receipt.ExpiresAt.UTC().Format(time.RFC3339), now.Format(time.RFC3339)),
		}
	}

	// 5. Payload binding check (detects any post-verification mutation of amounts/accounts).
	if receipt.IdempotencyKey != proposal.IdempotencyKey || receipt.PayloadHash != payloadHash {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationReceiptStateMismatch,
			Message: fmt.Sprintf("proposal payload hash %s does not match signed receipt payload hash %s", payloadHash[:16], safePrefix(receipt.PayloadHash, 16)),
		}
	}

	// 6. Live state diff and double-entry conservation re-verification under exclusive write lock.
	liveAccts := make(map[string]domain.Account, len(proposal.Legs))
	for _, leg := range proposal.Legs {
		acct, ok := s.accounts[leg.AccountID]
		if !ok {
			return domain.JournalEntry{}, false, &CommitError{
				Code:    domain.ViolationUnknownAccount,
				Message: fmt.Sprintf("account %q no longer exists", leg.AccountID),
			}
		}
		if acct.Status != domain.AccountStatusActive {
			return domain.JournalEntry{}, false, &CommitError{
				Code:    domain.ViolationReceiptStateMismatch,
				Message: fmt.Sprintf("account %q is no longer ACTIVE (status=%s)", acct.ID, acct.Status),
			}
		}
		liveAccts[acct.ID] = acct
	}

	liveDiff, diffViolations := verifier.ComputeDryRunDiff(proposal, liveAccts, s.totalBalancesLocked())
	if len(diffViolations) > 0 {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    diffViolations[0].Code,
			Message: diffViolations[0].Message,
		}
	}

	if liveDiff.DiffHash != receipt.DiffHash {
		return domain.JournalEntry{}, false, &CommitError{
			Code:    domain.ViolationReceiptStateMismatch,
			Message: fmt.Sprintf("live ledger state diff hash %s does not match signed receipt diff hash %s (state changed or receipt tampered)", liveDiff.DiffHash[:16], safePrefix(receipt.DiffHash, 16)),
		}
	}

	// 7. Re-verify overdraft bounds against live locked balances.
	for _, ad := range liveDiff.AccountDiffs {
		acct := s.accounts[ad.AccountID]
		if ad.AfterMinor < -acct.CreditLimit {
			return domain.JournalEntry{}, false, &CommitError{
				Code:    domain.ViolationOverdraftExceeded,
				Message: fmt.Sprintf("account %q post-commit balance %d breaches credit limit -%d", acct.ID, ad.AfterMinor, acct.CreditLimit),
			}
		}
	}

	// 8. Apply balance mutations atomically.
	for _, ad := range liveDiff.AccountDiffs {
		acct := s.accounts[ad.AccountID]
		acct.Balance = ad.AfterMinor
		s.accounts[ad.AccountID] = acct
	}

	// Update daily debit velocity counters.
	dayUTC := now.Format("2006-01-02")
	for _, leg := range proposal.Legs {
		if leg.Direction == domain.DirectionDebit {
			dk := dailyKey(leg.AccountID, dayUTC)
			updated, err := domain.CheckedAddInt64(s.dailyDebits[dk], leg.Amount.Amount)
			if err == nil {
				s.dailyDebits[dk] = updated
			}
		}
	}

	entryID := fmt.Sprintf("je_%06d", len(s.entries)+1)
	entry := domain.JournalEntry{
		ID:             entryID,
		ProposalID:     proposal.ProposalID,
		IdempotencyKey: proposal.IdempotencyKey,
		PayloadHash:    payloadHash,
		ReceiptID:      receipt.ReceiptID,
		Description:    proposal.Description,
		CommittedAt:    now,
		Legs:           append([]domain.JournalLeg(nil), proposal.Legs...),
	}
	s.entries = append(s.entries, entry)
	s.committedByKey[proposal.IdempotencyKey] = entry
	s.committedReceipts[receipt.ReceiptID] = entry.ID

	return entry, false, nil
}

// VerifyAndCommit atomically executes verification, receipt signing, and ledger commit
// under a serialized execution guard so high-concurrency callers experience deterministic
// linearizable balance transitions with zero overdrafts and zero stale-diff races.
func (s *Store) VerifyAndCommit(engine *verifier.Engine, proposal domain.ProposedAction) (domain.VerificationVerdict, *domain.JournalEntry, error) {
	s.execMu.Lock()
	defer s.execMu.Unlock()

	verdict := engine.Verify(proposal)
	if verdict.Status == domain.VerdictRejected || verdict.Receipt == nil {
		return verdict, nil, nil
	}

	entry, _, err := s.Commit(proposal, *verdict.Receipt, engine.Signer().PublicKey())
	if err != nil {
		return verdict, nil, err
	}
	return verdict, &entry, nil
}

// Reconcile replays every committed JournalEntry from initial opening balances using
// arbitrary-precision big.Int arithmetic to prove exact balance-sheet integrity.
func (s *Store) Reconcile() domain.ReconciliationReport {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.clock().UTC()
	var discrepancies []string

	replayed := make(map[string]*big.Int, len(s.openingBalances))
	for id, openBal := range s.openingBalances {
		replayed[id] = big.NewInt(openBal)
	}

	for _, entry := range s.entries {
		debits := make(map[domain.Currency]*big.Int)
		credits := make(map[domain.Currency]*big.Int)
		for _, leg := range entry.Legs {
			cur := leg.Amount.Currency
			if _, ok := debits[cur]; !ok {
				debits[cur] = new(big.Int)
				credits[cur] = new(big.Int)
			}
			amt := big.NewInt(leg.Amount.Amount)
			switch leg.Direction {
			case domain.DirectionDebit:
				debits[cur].Add(debits[cur], amt)
				if b, ok := replayed[leg.AccountID]; ok {
					b.Sub(b, amt)
				}
			case domain.DirectionCredit:
				credits[cur].Add(credits[cur], amt)
				if b, ok := replayed[leg.AccountID]; ok {
					b.Add(b, amt)
				}
			}
		}
		for cur, d := range debits {
			c := credits[cur]
			if d.Cmp(c) != 0 {
				discrepancies = append(discrepancies, fmt.Sprintf("entry %s unbalanced for %s: debits=%s credits=%s", entry.ID, cur, d.String(), c.String()))
			}
		}
	}

	currentTotals := make(map[domain.Currency]*big.Int)
	replayedTotals := make(map[domain.Currency]*big.Int)
	curSet := make(map[domain.Currency]bool)

	acctIDs := make([]string, 0, len(s.accounts))
	for id := range s.accounts {
		acctIDs = append(acctIDs, id)
	}
	sort.Strings(acctIDs)

	for _, id := range acctIDs {
		acct := s.accounts[id]
		curSet[acct.Currency] = true
		if _, ok := currentTotals[acct.Currency]; !ok {
			currentTotals[acct.Currency] = new(big.Int)
			replayedTotals[acct.Currency] = new(big.Int)
		}
		liveBig := big.NewInt(acct.Balance)
		repBig := replayed[id]
		if repBig == nil {
			repBig = new(big.Int)
		}
		currentTotals[acct.Currency].Add(currentTotals[acct.Currency], liveBig)
		replayedTotals[acct.Currency].Add(replayedTotals[acct.Currency], repBig)

		if liveBig.Cmp(repBig) != 0 {
			discrepancies = append(discrepancies, fmt.Sprintf("account %s balance drift: live=%s replayed=%s", id, liveBig.String(), repBig.String()))
		}
		if acct.Balance < -acct.CreditLimit {
			discrepancies = append(discrepancies, fmt.Sprintf("account %s overdraft breach: balance=%d credit_limit=%d", id, acct.Balance, acct.CreditLimit))
		}
	}

	currencies := make([]domain.Currency, 0, len(curSet))
	for cur := range curSet {
		currencies = append(currencies, cur)
	}
	sort.Slice(currencies, func(i, j int) bool { return currencies[i] < currencies[j] })

	summaries := make([]domain.ReconciliationCurrencySummary, 0, len(currencies))
	for _, cur := range currencies {
		openTot := s.openingTotals[cur]
		if openTot == nil {
			openTot = new(big.Int)
		}
		curTot := currentTotals[cur]
		repTot := replayedTotals[cur]
		conserved := openTot.Cmp(curTot) == 0 && curTot.Cmp(repTot) == 0
		if !conserved {
			discrepancies = append(discrepancies, fmt.Sprintf("currency %s total mismatch: opening=%s current=%s replayed=%s", cur, openTot.String(), curTot.String(), repTot.String()))
		}
		summaries = append(summaries, domain.ReconciliationCurrencySummary{
			Currency:              cur,
			OpeningTotalMinor:     openTot.String(),
			CurrentTotalMinor:     curTot.String(),
			ReplayedTotalMinor:    repTot.String(),
			CurrentTotalFormatted: domain.FormatBigMinor(curTot, cur),
			Conserved:             conserved,
		})
	}

	return domain.ReconciliationReport{
		Balanced:      len(discrepancies) == 0,
		AccountCount:  len(s.accounts),
		EntryCount:    len(s.entries),
		Currencies:    summaries,
		Discrepancies: discrepancies,
		ReconciledAt:  now,
	}
}

func dailyKey(accountID, dayUTC string) string {
	return accountID + "|" + dayUTC
}

func safePrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
