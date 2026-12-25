package sim_test

import (
	"os"
	"runtime"
	"testing"

	"github.com/naufalandya/ledger-guard/internal/sim"
)

func TestRunSimulationAndWriteReports(t *testing.T) {
	report, err := sim.RunSimulation(runtime.Version())
	if err != nil {
		t.Fatalf("RunSimulation failed: %v", err)
	}
	if report.TotalScenarios != 11 {
		t.Fatalf("TotalScenarios = %d, want 11", report.TotalScenarios)
	}
	if report.PassedScenarios != report.TotalScenarios {
		for _, s := range report.Scenarios {
			if !s.Passed {
				t.Errorf("scenario %s (%s) failed: expected=%s actual=%s detail=%s",
					s.ID, s.Name, s.ExpectedOutcome, s.ActualOutcome, s.Detail)
			}
		}
		t.Fatalf("PassedScenarios = %d/%d", report.PassedScenarios, report.TotalScenarios)
	}
	if !report.Reconciliation.Balanced {
		t.Fatalf("reconciliation not balanced: %+v", report.Reconciliation)
	}
	if report.ConcurrencyCheck.ApprovedCommits != 10 || report.ConcurrencyCheck.RejectedOverdrafts != 90 || report.ConcurrencyCheck.FinalBalanceMinor != 0 {
		t.Fatalf("unexpected concurrency check results: %+v", report.ConcurrencyCheck)
	}

	outDir := t.TempDir()
	mdPath, jsonPath, err := sim.WriteReportFiles(report, outDir)
	if err != nil {
		t.Fatalf("WriteReportFiles: %v", err)
	}
	for _, p := range []string{mdPath, jsonPath} {
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty report file at %s (err=%v)", p, err)
		}
	}
}
