package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/naufalandya/ledger-guard/internal/api"
	"github.com/naufalandya/ledger-guard/internal/ledger"
	"github.com/naufalandya/ledger-guard/internal/sim"
	"github.com/naufalandya/ledger-guard/internal/verifier"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			log.Fatalf("serve error: %v", err)
		}
	case "simulate":
		if err := runSimulate(os.Args[2:]); err != nil {
			log.Fatalf("simulate error: %v", err)
		}
	case "version", "--version", "-v":
		fmt.Printf("ledger-guard %s (%s)\n", version, runtime.Version())
	default:
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `ledger-guard — Deterministic Double-Entry Financial Invariant Verifier & Idempotency Gate

Usage:
  ledger-guard serve    [--addr :8080] [--seed=true] [--key-id lg-ed25519-01]
  ledger-guard simulate [--out-dir reports]
  ledger-guard version
`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":8080", "HTTP listen address")
	seed := fs.Bool("seed", true, "seed ledger with demo IDR/USD/SGD accounts")
	keyID := fs.String("key-id", "lg-ed25519-01", "Ed25519 signing key identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}

	store := ledger.NewStore()
	if *seed {
		if err := sim.SeedDemoLedger(store); err != nil {
			return fmt.Errorf("seed demo ledger: %w", err)
		}
	}

	signer, err := verifier.NewReceiptSigner(*keyID)
	if err != nil {
		return err
	}
	engine := verifier.NewEngine(store, verifier.DefaultPolicyConfig(), signer)
	handler := api.NewServer(store, engine)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("ledger-guard listening on %s (key_id=%s pub=%s)", *addr, signer.KeyID(), signer.PublicKeyHex()[:16]+"...")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func runSimulate(args []string) error {
	fs := flag.NewFlagSet("simulate", flag.ContinueOnError)
	outDir := fs.String("out-dir", "reports", "directory to write invariant verification reports")
	if err := fs.Parse(args); err != nil {
		return err
	}

	report, err := sim.RunSimulation(runtime.Version())
	if err != nil {
		return err
	}

	mdPath, jsonPath, err := sim.WriteReportFiles(report, *outDir)
	if err != nil {
		return err
	}

	fmt.Printf("ledger-guard simulation complete: %d/%d scenarios passed | reconciled=%t\n",
		report.PassedScenarios, report.TotalScenarios, report.Reconciliation.Balanced)
	for _, s := range report.Scenarios {
		mark := "PASS"
		if !s.Passed {
			mark = "FAIL"
		}
		fmt.Printf("  [%s] %s %-52s -> %s (%d us)\n", mark, s.ID, s.Name, s.ActualOutcome, s.DurationMicros)
	}
	fmt.Printf("  [RACE] %d goroutines -> %d approved, %d overdrafts blocked, final_balance=%d, reconciled=%t (%d us)\n",
		report.ConcurrencyCheck.Goroutines,
		report.ConcurrencyCheck.ApprovedCommits,
		report.ConcurrencyCheck.RejectedOverdrafts,
		report.ConcurrencyCheck.FinalBalanceMinor,
		report.ConcurrencyCheck.Reconciled,
		report.ConcurrencyCheck.DurationMicros,
	)
	fmt.Printf("Reports written:\n  - %s\n  - %s\n", mdPath, jsonPath)

	if report.PassedScenarios != report.TotalScenarios || !report.Reconciliation.Balanced {
		return fmt.Errorf("simulation failed: passed=%d/%d balanced=%t", report.PassedScenarios, report.TotalScenarios, report.Reconciliation.Balanced)
	}
	return nil
}
