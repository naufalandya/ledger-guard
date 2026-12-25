package verifier

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"math/big"
	"sort"

	"github.com/naufalandya/ledger-guard/internal/domain"
)

func writeLenBytes(h hash.Hash, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

func writeLenString(h hash.Hash, s string) {
	writeLenBytes(h, []byte(s))
}

func writeInt64(h hash.Hash, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = h.Write(buf[:])
}

// HashProposal computes a collision-resistant SHA-256 fingerprint over the canonical
// economic payload and idempotency key of a ProposedAction.
// Non-economic retry metadata (CreatedAt, ProposalID) are intentionally excluded so
// network retries with the same IdempotencyKey and identical legs match deterministically,
// while any change to accounts, amounts, currencies, directions, memos, or reference bounds
// produces a distinct digest.
func HashProposal(p domain.ProposedAction) string {
	h := sha256.New()
	writeLenString(h, "ledger-guard.proposal.v1")
	writeLenString(h, p.IdempotencyKey)
	writeLenString(h, p.AgentID)

	if p.ReferenceAmount != nil {
		writeInt64(h, 1)
		writeInt64(h, p.ReferenceAmount.Amount)
		writeLenString(h, string(p.ReferenceAmount.Currency))
	} else {
		writeInt64(h, 0)
	}

	writeInt64(h, int64(len(p.Legs)))
	for _, leg := range p.Legs {
		writeLenString(h, leg.AccountID)
		writeLenString(h, string(leg.Direction))
		writeInt64(h, leg.Amount.Amount)
		writeLenString(h, string(leg.Amount.Currency))
		writeLenString(h, leg.Memo)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// HashDiff computes a canonical SHA-256 digest over a DryRunDiff's exact account transitions
// and per-currency conservation proofs.
func HashDiff(d domain.DryRunDiff) string {
	h := sha256.New()
	writeLenString(h, "ledger-guard.diff.v1")
	writeLenString(h, d.IdempotencyKey)

	diffs := make([]domain.AccountDiff, len(d.AccountDiffs))
	copy(diffs, d.AccountDiffs)
	sort.Slice(diffs, func(i, j int) bool {
		return diffs[i].AccountID < diffs[j].AccountID
	})

	writeInt64(h, int64(len(diffs)))
	for _, ad := range diffs {
		writeLenString(h, ad.AccountID)
		writeLenString(h, string(ad.Currency))
		writeInt64(h, ad.BeforeMinor)
		writeInt64(h, ad.DeltaMinor)
		writeInt64(h, ad.AfterMinor)
	}

	cons := make([]domain.CurrencyConservation, len(d.Conservation))
	copy(cons, d.Conservation)
	sort.Slice(cons, func(i, j int) bool {
		return cons[i].Currency < cons[j].Currency
	})

	writeInt64(h, int64(len(cons)))
	for _, c := range cons {
		writeLenString(h, string(c.Currency))
		writeLenString(h, c.TotalDebitsMinor)
		writeLenString(h, c.TotalCreditsMinor)
		writeLenString(h, c.LedgerSumBefore)
		writeLenString(h, c.LedgerSumAfter)
		if c.Conserved {
			writeInt64(h, 1)
		} else {
			writeInt64(h, 0)
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// CanonicalReceiptSigningBytes builds the exact byte sequence signed by Ed25519.
func CanonicalReceiptSigningBytes(r domain.SignedReceipt) []byte {
	h := sha256.New()
	writeLenString(h, "ledger-guard.receipt.v1")
	writeLenString(h, r.ReceiptID)
	writeLenString(h, r.ProposalID)
	writeLenString(h, r.IdempotencyKey)
	writeLenString(h, r.PayloadHash)
	writeLenString(h, r.DiffHash)
	writeInt64(h, r.IssuedAt.UTC().UnixNano())
	writeInt64(h, r.ExpiresAt.UTC().UnixNano())
	writeLenString(h, r.KeyID)
	return h.Sum(nil)
}

// ComputeDryRunDiff deterministically computes exact before/after account balances,
// per-currency double-entry conservation proofs, and the canonical DiffHash.
func ComputeDryRunDiff(
	proposal domain.ProposedAction,
	accounts map[string]domain.Account,
	ledgerTotals map[domain.Currency]*big.Int,
) (*domain.DryRunDiff, []domain.InvariantViolation) {
	var violations []domain.InvariantViolation

	deltas := make(map[string]*big.Int)
	debitsByCur := make(map[domain.Currency]*big.Int)
	creditsByCur := make(map[domain.Currency]*big.Int)

	for _, leg := range proposal.Legs {
		cur := leg.Amount.Currency
		if _, ok := debitsByCur[cur]; !ok {
			debitsByCur[cur] = new(big.Int)
			creditsByCur[cur] = new(big.Int)
		}
		if _, ok := deltas[leg.AccountID]; !ok {
			deltas[leg.AccountID] = new(big.Int)
		}
		amt := big.NewInt(leg.Amount.Amount)
		switch leg.Direction {
		case domain.DirectionDebit:
			debitsByCur[cur].Add(debitsByCur[cur], amt)
			deltas[leg.AccountID].Sub(deltas[leg.AccountID], amt)
		case domain.DirectionCredit:
			creditsByCur[cur].Add(creditsByCur[cur], amt)
			deltas[leg.AccountID].Add(deltas[leg.AccountID], amt)
		}
	}

	accountIDs := make([]string, 0, len(deltas))
	for id := range deltas {
		accountIDs = append(accountIDs, id)
	}
	sort.Strings(accountIDs)

	accountDiffs := make([]domain.AccountDiff, 0, len(accountIDs))
	netDeltaByCur := make(map[domain.Currency]*big.Int)

	for _, id := range accountIDs {
		acct, ok := accounts[id]
		if !ok {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationUnknownAccount,
				AccountID: id,
				Message:   fmt.Sprintf("account %q does not exist in ledger", id),
			})
			continue
		}

		deltaBig := deltas[id]
		if !deltaBig.IsInt64() {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationArithmeticOverflow,
				AccountID: id,
				Message:   fmt.Sprintf("net delta for account %q overflows int64", id),
			})
			continue
		}
		delta := deltaBig.Int64()

		after, err := domain.CheckedAddInt64(acct.Balance, delta)
		if err != nil {
			violations = append(violations, domain.InvariantViolation{
				Code:      domain.ViolationArithmeticOverflow,
				AccountID: id,
				Message:   fmt.Sprintf("post-transaction balance for account %q overflows int64: %v", id, err),
			})
			continue
		}

		if _, ok := netDeltaByCur[acct.Currency]; !ok {
			netDeltaByCur[acct.Currency] = new(big.Int)
		}
		netDeltaByCur[acct.Currency].Add(netDeltaByCur[acct.Currency], deltaBig)

		accountDiffs = append(accountDiffs, domain.AccountDiff{
			AccountID:       acct.ID,
			Currency:        acct.Currency,
			BeforeMinor:     acct.Balance,
			DeltaMinor:      delta,
			AfterMinor:      after,
			BeforeFormatted: domain.FormatMinor(acct.Balance, acct.Currency),
			AfterFormatted:  domain.FormatMinor(after, acct.Currency),
		})
	}

	currencies := make([]domain.Currency, 0, len(debitsByCur))
	for c := range debitsByCur {
		currencies = append(currencies, c)
	}
	sort.Slice(currencies, func(i, j int) bool {
		return currencies[i] < currencies[j]
	})

	conservation := make([]domain.CurrencyConservation, 0, len(currencies))
	for _, cur := range currencies {
		beforeTotal := new(big.Int)
		if t, ok := ledgerTotals[cur]; ok && t != nil {
			beforeTotal.Set(t)
		}
		afterTotal := new(big.Int).Set(beforeTotal)
		if nd, ok := netDeltaByCur[cur]; ok && nd != nil {
			afterTotal.Add(afterTotal, nd)
		}

		debits := debitsByCur[cur]
		credits := creditsByCur[cur]
		conserved := debits.Cmp(credits) == 0 && beforeTotal.Cmp(afterTotal) == 0

		if !conserved {
			violations = append(violations, domain.InvariantViolation{
				Code: domain.ViolationConservationViolation,
				Message: fmt.Sprintf(
					"conservation invariant broken for %s: debits=%s credits=%s ledger_before=%s ledger_after=%s",
					cur, debits.String(), credits.String(), beforeTotal.String(), afterTotal.String(),
				),
			})
		}

		conservation = append(conservation, domain.CurrencyConservation{
			Currency:          cur,
			TotalDebitsMinor:  debits.String(),
			TotalCreditsMinor: credits.String(),
			LedgerSumBefore:   beforeTotal.String(),
			LedgerSumAfter:    afterTotal.String(),
			Conserved:         conserved,
		})
	}

	diff := &domain.DryRunDiff{
		ProposalID:     proposal.ProposalID,
		IdempotencyKey: proposal.IdempotencyKey,
		AccountDiffs:   accountDiffs,
		Conservation:   conservation,
	}
	diff.DiffHash = HashDiff(*diff)
	return diff, violations
}
