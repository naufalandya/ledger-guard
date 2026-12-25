package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/naufalandya/ledger-guard/internal/domain"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// Server exposes ledger-guard as a deterministic HTTP safety boundary for AI agents.
type Server struct {
	store  *ledger.Store
	engine *verifier.Engine
	mux    *http.ServeMux
}

// CommitRequest pairs a ProposedAction with the Ed25519 SignedReceipt obtained from /v1/proposals/verify.
type CommitRequest struct {
	Proposal domain.ProposedAction `json:"proposal"`
	Receipt  domain.SignedReceipt  `json:"receipt"`
}

// CommitResponse returns the committed immutable JournalEntry and whether it was an idempotent replay.
type CommitResponse struct {
	Entry    domain.JournalEntry `json:"entry"`
	Replayed bool                `json:"replayed"`
}

// AccountView enriches Account with a human-readable formatted balance string.
type AccountView struct {
	domain.Account
	BalanceFormatted string `json:"balance_formatted"`
}

// NewServer constructs the HTTP API handler with Go 1.25 method-scoped ServeMux routing.
func NewServer(store *ledger.Store, engine *verifier.Engine) *Server {
	s := &Server{
		store:  store,
		engine: engine,
		mux:    http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/accounts", s.handleListAccounts)
	s.mux.HandleFunc("GET /v1/accounts/{id}", s.handleGetAccount)
	s.mux.HandleFunc("POST /v1/proposals/verify", s.handleVerifyProposal)
	s.mux.HandleFunc("POST /v1/proposals/commit", s.handleCommitProposal)
	s.mux.HandleFunc("GET /v1/reconcile", s.handleReconcile)
	return s
}

// ServeHTTP delegates to the internal ServeMux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":         "ok",
		"service":        "ledger-guard",
		"key_id":         s.engine.Signer().KeyID(),
		"public_key_hex": s.engine.Signer().PublicKeyHex(),
	})
}

func (s *Server) handleListAccounts(w http.ResponseWriter, _ *http.Request) {
	accounts := s.store.ListAccounts()
	views := make([]AccountView, 0, len(accounts))
	for _, a := range accounts {
		views = append(views, AccountView{
			Account:          a,
			BalanceFormatted: domain.FormatMinor(a.Balance, a.Currency),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accounts": views,
		"count":    len(views),
	})
}

func (s *Server) handleGetAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	acct, ok := s.store.GetAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"code":    string(domain.ViolationUnknownAccount),
			"message": "account not found",
		})
		return
	}
	writeJSON(w, http.StatusOK, AccountView{
		Account:          acct,
		BalanceFormatted: domain.FormatMinor(acct.Balance, acct.Currency),
	})
}

func (s *Server) handleVerifyProposal(w http.ResponseWriter, r *http.Request) {
	var proposal domain.ProposedAction
	if err := decodeJSON(w, r, &proposal); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"code":    "INVALID_JSON",
			"message": err.Error(),
		})
		return
	}

	verdict := s.engine.Verify(proposal)
	status := http.StatusOK
	if verdict.Status == domain.VerdictRejected {
		status = http.StatusUnprocessableEntity
		for _, v := range verdict.Violations {
			if v.Code == domain.ViolationIdempotencyConflict {
				status = http.StatusConflict
				break
			}
		}
	}
	writeJSON(w, status, verdict)
}

func (s *Server) handleCommitProposal(w http.ResponseWriter, r *http.Request) {
	var req CommitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"code":    "INVALID_JSON",
			"message": err.Error(),
		})
		return
	}

	entry, replayed, err := s.store.Commit(req.Proposal, req.Receipt, s.engine.Signer().PublicKey())
	if err != nil {
		var commitErr *ledger.CommitError
		if errors.As(err, &commitErr) {
			httpStatus := http.StatusUnprocessableEntity
			switch commitErr.Code {
			case domain.ViolationInvalidSignature:
				httpStatus = http.StatusForbidden
			case domain.ViolationIdempotencyConflict, domain.ViolationReceiptAlreadyUsed, domain.ViolationReceiptStateMismatch:
				httpStatus = http.StatusConflict
			}
			writeJSON(w, httpStatus, commitErr)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"code":    "INTERNAL_ERROR",
			"message": err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, CommitResponse{
		Entry:    entry,
		Replayed: replayed,
	})
}

func (s *Server) handleReconcile(w http.ResponseWriter, _ *http.Request) {
	report := s.store.Reconcile()
	status := http.StatusOK
	if !report.Balanced {
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, report)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}
