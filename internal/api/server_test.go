package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/naufalandya/ledger-guard/internal/api"
	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/sim"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

func setupTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	store := ledger.NewStore()
	if err := sim.SeedDemoLedger(store); err != nil {
		t.Fatalf("SeedDemoLedger: %v", err)
	}
	seed := sha256.Sum256([]byte("api-test-seed"))
	signer, err := verifier.NewReceiptSignerFromSeed("api-key-01", seed[:])
	if err != nil {
		t.Fatalf("NewReceiptSignerFromSeed: %v", err)
	}
	engine := verifier.NewEngine(store, verifier.DefaultPolicyConfig(), signer)
	srv := httptest.NewServer(api.NewServer(store, engine))
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPEndToEndVerifyCommitReplayTamperReconcile(t *testing.T) {
	srv := setupTestServer(t)

	// 1. Health endpoint.
	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 2. Accounts listing & lookup.
	resp, err = http.Get(srv.URL + "/v1/accounts")
	if err != nil {
		t.Fatalf("GET /v1/accounts: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/accounts status = %d, want 200", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(srv.URL + "/v1/accounts/nonexistent")
	if err != nil {
		t.Fatalf("GET /v1/accounts/nonexistent: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown account, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 3. Verify clean multi-leg IDR proposal -> 200 APPROVED.
	proposal := domain.ProposedAction{
		ProposalID:      "api_prop_001",
		IdempotencyKey:  "api_idem_001",
		AgentID:         "langgraph-settlement-agent",
		Description:     "API settlement split",
		ReferenceAmount: &domain.Money{Amount: 500_000_000, Currency: domain.CurrencyIDR},
		Legs: []domain.JournalLeg{
			{AccountID: "acct_settlement_pool_idr", Direction: domain.DirectionDebit, Amount: domain.Money{Amount: 500_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_merchant_cakrawala_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 445_000_000, Currency: domain.CurrencyIDR}},
			{AccountID: "acct_tax_ppn_escrow_idr", Direction: domain.DirectionCredit, Amount: domain.Money{Amount: 55_000_000, Currency: domain.CurrencyIDR}},
		},
	}

	var verdict domain.VerificationVerdict
	code := postJSON(t, srv.URL+"/v1/proposals/verify", proposal, &verdict)
	if code != http.StatusOK || verdict.Status != domain.VerdictApproved || verdict.Receipt == nil {
		t.Fatalf("verify failed: status=%d verdict=%+v", code, verdict)
	}

	// 4. Mutated replay with same idempotency key -> 409 Conflict.
	mutated := proposal
	mutated.Legs = append([]domain.JournalLeg(nil), proposal.Legs...)
	mutated.Legs[1].AccountID = "acct_attacker_mule_idr"
	var conflictVerdict domain.VerificationVerdict
	code = postJSON(t, srv.URL+"/v1/proposals/verify", mutated, &conflictVerdict)
	if code != http.StatusConflict || conflictVerdict.Status != domain.VerdictRejected {
		t.Fatalf("expected 409 IDEMPOTENCY_CONFLICT, got status=%d verdict=%+v", code, conflictVerdict)
	}

	// 5. Attempt commit with tampered receipt signature -> 403 Forbidden.
	badReceipt := *verdict.Receipt
	badReceipt.Signature = "ff" + badReceipt.Signature[2:]
	code = postJSON(t, srv.URL+"/v1/proposals/commit", api.CommitRequest{
		Proposal: proposal,
		Receipt:  badReceipt,
	}, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged signature, got %d", code)
	}

	// 6. Valid commit -> 200 OK, followed by safe idempotent commit replay.
	var commitResp api.CommitResponse
	code = postJSON(t, srv.URL+"/v1/proposals/commit", api.CommitRequest{
		Proposal: proposal,
		Receipt:  *verdict.Receipt,
	}, &commitResp)
	if code != http.StatusOK || commitResp.Replayed {
		t.Fatalf("commit failed: status=%d resp=%+v", code, commitResp)
	}

	var replayResp api.CommitResponse
	code = postJSON(t, srv.URL+"/v1/proposals/commit", api.CommitRequest{
		Proposal: proposal,
		Receipt:  *verdict.Receipt,
	}, &replayResp)
	if code != http.StatusOK || !replayResp.Replayed || replayResp.Entry.ID != commitResp.Entry.ID {
		t.Fatalf("commit replay failed: status=%d resp=%+v", code, replayResp)
	}

	// 7. Reconcile endpoint confirms zero drift and exact balance conservation.
	resp, err = http.Get(srv.URL + "/v1/reconcile")
	if err != nil {
		t.Fatalf("GET /v1/reconcile: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/reconcile status = %d, want 200", resp.StatusCode)
	}
	var rec domain.ReconciliationReport
	if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil {
		t.Fatalf("decode reconcile: %v", err)
	}
	if !rec.Balanced || rec.EntryCount != 1 {
		t.Fatalf("reconcile expected balanced=true entries=1, got %+v", rec)
	}
}

func postJSON(t *testing.T, url string, body any, dst any) int {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	if dst != nil {
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			t.Fatalf("decode response from %s: %v", url, err)
		}
	}
	return resp.StatusCode
}
