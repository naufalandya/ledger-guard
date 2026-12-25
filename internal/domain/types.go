package domain

import "time"

// AccountType classifies ledger accounts under standard accounting categories.
type AccountType string

const (
	AccountTypeAsset     AccountType = "ASSET"
	AccountTypeLiability AccountType = "LIABILITY"
	AccountTypeEquity    AccountType = "EQUITY"
	AccountTypeRevenue   AccountType = "REVENUE"
	AccountTypeExpense   AccountType = "EXPENSE"
)

// AccountStatus governs whether an account is permitted to participate in postings.
type AccountStatus string

const (
	AccountStatusActive     AccountStatus = "ACTIVE"
	AccountStatusFrozen     AccountStatus = "FROZEN"
	AccountStatusSanctioned AccountStatus = "SANCTIONED"
	AccountStatusClosed     AccountStatus = "CLOSED"
)

// Account models a single-currency ledger account with exact minor-unit balance and guardrails.
type Account struct {
	ID                 string        `json:"id"`
	Name               string        `json:"name"`
	Type               AccountType   `json:"type"`
	Currency           Currency      `json:"currency"`
	Balance            int64         `json:"balance_minor"`
	CreditLimit        int64         `json:"credit_limit_minor"`
	DailyVelocityLimit int64         `json:"daily_velocity_limit_minor"`
	TypicalDebitMinor  int64         `json:"typical_debit_minor,omitempty"`
	Status             AccountStatus `json:"status"`
}

// EntryDirection specifies whether a journal leg debits (outflow) or credits (inflow) an account.
type EntryDirection string

const (
	DirectionDebit  EntryDirection = "DEBIT"
	DirectionCredit EntryDirection = "CREDIT"
)

// JournalLeg is one atomic posting line inside a double-entry journal transaction.
type JournalLeg struct {
	AccountID string         `json:"account_id"`
	Direction EntryDirection `json:"direction"`
	Amount    Money          `json:"amount"`
	Memo      string         `json:"memo,omitempty"`
}

// JournalEntry is an immutable committed double-entry record in the ledger.
type JournalEntry struct {
	ID             string       `json:"id"`
	ProposalID     string       `json:"proposal_id"`
	IdempotencyKey string       `json:"idempotency_key"`
	PayloadHash    string       `json:"payload_hash"`
	ReceiptID      string       `json:"receipt_id"`
	Description    string       `json:"description"`
	CommittedAt    time.Time    `json:"committed_at"`
	Legs           []JournalLeg `json:"legs"`
}

// ProposedAction represents an unverified financial transaction proposed by an AI agent.
type ProposedAction struct {
	ProposalID      string       `json:"proposal_id"`
	IdempotencyKey  string       `json:"idempotency_key"`
	AgentID         string       `json:"agent_id"`
	Description     string       `json:"description"`
	CreatedAt       time.Time    `json:"created_at,omitempty"`
	ReferenceAmount *Money       `json:"reference_amount,omitempty"`
	Legs            []JournalLeg `json:"legs"`
}

// ViolationCode identifies the deterministic invariant violated by a proposed action.
type ViolationCode string

const (
	ViolationEmptyProposal         ViolationCode = "EMPTY_PROPOSAL"
	ViolationMissingIdempotencyKey ViolationCode = "MISSING_IDEMPOTENCY_KEY"
	ViolationInvalidDirection      ViolationCode = "INVALID_DIRECTION"
	ViolationInvalidAmount         ViolationCode = "INVALID_AMOUNT"
	ViolationInvalidCurrency       ViolationCode = "INVALID_CURRENCY"
	ViolationUnknownAccount        ViolationCode = "UNKNOWN_ACCOUNT"
	ViolationCurrencyMismatch      ViolationCode = "CURRENCY_MISMATCH"
	ViolationAccountFrozen         ViolationCode = "ACCOUNT_FROZEN"
	ViolationAccountSanctioned     ViolationCode = "ACCOUNT_SANCTIONED"
	ViolationAccountClosed         ViolationCode = "ACCOUNT_CLOSED"
	ViolationSelfTransferLoop      ViolationCode = "SELF_TRANSFER_LOOP"
	ViolationUnbalancedEntry       ViolationCode = "UNBALANCED_ENTRY"
	ViolationOverdraftExceeded     ViolationCode = "OVERDRAFT_EXCEEDED"
	ViolationTxCeilingExceeded     ViolationCode = "TX_CEILING_EXCEEDED"
	ViolationDailyVelocityExceeded ViolationCode = "DAILY_VELOCITY_EXCEEDED"
	ViolationDecimalShiftAnomaly   ViolationCode = "DECIMAL_SHIFT_ANOMALY"
	ViolationIdempotencyConflict   ViolationCode = "IDEMPOTENCY_CONFLICT"
	ViolationConservationViolation ViolationCode = "CONSERVATION_VIOLATION"
	ViolationArithmeticOverflow    ViolationCode = "ARITHMETIC_OVERFLOW"
	ViolationInvalidSignature      ViolationCode = "INVALID_SIGNATURE"
	ViolationReceiptExpired        ViolationCode = "RECEIPT_EXPIRED"
	ViolationReceiptStateMismatch  ViolationCode = "RECEIPT_STATE_MISMATCH"
	ViolationReceiptAlreadyUsed    ViolationCode = "RECEIPT_ALREADY_USED"
)

// InvariantViolation describes a concrete failure detected during deterministic verification.
type InvariantViolation struct {
	Code      ViolationCode `json:"code"`
	Field     string        `json:"field,omitempty"`
	AccountID string        `json:"account_id,omitempty"`
	Message   string        `json:"message"`
}

// AccountDiff captures the exact before/after state of a single account in a dry-run simulation.
type AccountDiff struct {
	AccountID       string   `json:"account_id"`
	Currency        Currency `json:"currency"`
	BeforeMinor     int64    `json:"before_minor"`
	DeltaMinor      int64    `json:"delta_minor"`
	AfterMinor      int64    `json:"after_minor"`
	BeforeFormatted string   `json:"before_formatted"`
	AfterFormatted  string   `json:"after_formatted"`
}

// CurrencyConservation records exact arbitrary-precision conservation proof for a single currency.
type CurrencyConservation struct {
	Currency          Currency `json:"currency"`
	TotalDebitsMinor  string   `json:"total_debits_minor"`
	TotalCreditsMinor string   `json:"total_credits_minor"`
	LedgerSumBefore   string   `json:"ledger_sum_before_minor"`
	LedgerSumAfter    string   `json:"ledger_sum_after_minor"`
	Conserved         bool     `json:"conserved"`
}

// DryRunDiff holds the complete deterministic state transition computed before committing.
type DryRunDiff struct {
	ProposalID     string                 `json:"proposal_id"`
	IdempotencyKey string                 `json:"idempotency_key"`
	AccountDiffs   []AccountDiff          `json:"account_diffs"`
	Conservation   []CurrencyConservation `json:"conservation"`
	DiffHash       string                 `json:"diff_hash"`
}

// SignedReceipt is an Ed25519 cryptographic attestation binding a verified proposal to its exact dry-run state diff.
type SignedReceipt struct {
	ReceiptID      string    `json:"receipt_id"`
	ProposalID     string    `json:"proposal_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	PayloadHash    string    `json:"payload_hash"`
	DiffHash       string    `json:"diff_hash"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	KeyID          string    `json:"key_id"`
	PublicKey      string    `json:"public_key_hex"`
	Signature      string    `json:"signature_hex"`
}

// VerdictStatus summarizes the deterministic outcome of proposal verification.
type VerdictStatus string

const (
	VerdictApproved       VerdictStatus = "APPROVED"
	VerdictApprovedReplay VerdictStatus = "APPROVED_REPLAY"
	VerdictRejected       VerdictStatus = "REJECTED"
)

// VerificationVerdict is the full structured response produced by the verifier engine.
type VerificationVerdict struct {
	Status         VerdictStatus        `json:"status"`
	ProposalID     string               `json:"proposal_id"`
	IdempotencyKey string               `json:"idempotency_key"`
	PayloadHash    string               `json:"payload_hash"`
	Replay         bool                 `json:"replay"`
	Violations     []InvariantViolation `json:"violations,omitempty"`
	Diff           *DryRunDiff          `json:"diff,omitempty"`
	Receipt        *SignedReceipt       `json:"receipt,omitempty"`
	EvaluatedAt    time.Time            `json:"evaluated_at"`
}

// ReconciliationCurrencySummary holds exact reconciliation metrics for one currency.
type ReconciliationCurrencySummary struct {
	Currency              Currency `json:"currency"`
	OpeningTotalMinor     string   `json:"opening_total_minor"`
	CurrentTotalMinor     string   `json:"current_total_minor"`
	ReplayedTotalMinor    string   `json:"replayed_total_minor"`
	CurrentTotalFormatted string   `json:"current_total_formatted"`
	Conserved             bool     `json:"conserved"`
}

// ReconciliationReport verifies end-to-end balance-sheet integrity across the ledger.
type ReconciliationReport struct {
	Balanced      bool                            `json:"balanced"`
	AccountCount  int                             `json:"account_count"`
	EntryCount    int                             `json:"entry_count"`
	Currencies    []ReconciliationCurrencySummary `json:"currencies"`
	Discrepancies []string                        `json:"discrepancies,omitempty"`
	ReconciledAt  time.Time                       `json:"reconciled_at"`
}
