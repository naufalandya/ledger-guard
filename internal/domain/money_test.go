package domain

import (
	"errors"
	"math"
	"testing"
)

func TestMoneyExactHugeIDRAmountZeroFloatDrift(t *testing.T) {
	// Rp 999.999.999.999,50 = 99,999,999,999,950 minor units (sen).
	// A float64 representation of 999999999999.50 loses sub-cent precision under repeated ops;
	// exact int64 minor units must remain bit-exact across 1,000 additions and subtractions.
	huge, err := ParseMoney("999999999999.50", CurrencyIDR)
	if err != nil {
		t.Fatalf("ParseMoney failed: %v", err)
	}
	const wantMinor int64 = 99_999_999_999_950
	if huge.Amount != wantMinor {
		t.Fatalf("got %d minor units, want %d", huge.Amount, wantMinor)
	}
	if got, want := huge.Format(), "Rp 999.999.999.999,50"; got != want {
		t.Fatalf("Format() = %q, want %q", got, want)
	}

	oneSen := Money{Amount: 1, Currency: CurrencyIDR}
	acc := huge
	for i := 0; i < 1000; i++ {
		acc, err = acc.Add(oneSen)
		if err != nil {
			t.Fatalf("Add failed at iter %d: %v", i, err)
		}
	}
	for i := 0; i < 1000; i++ {
		acc, err = acc.Sub(oneSen)
		if err != nil {
			t.Fatalf("Sub failed at iter %d: %v", i, err)
		}
	}
	if acc.Amount != wantMinor {
		t.Fatalf("precision drift detected: got %d, want %d", acc.Amount, wantMinor)
	}

	// Add 50 sen to roll over cleanly to Rp 1.000.000.000.000,00 (1 trillion IDR).
	rolled, err := huge.Add(Money{Amount: 50, Currency: CurrencyIDR})
	if err != nil {
		t.Fatalf("rollover Add failed: %v", err)
	}
	if got, want := rolled.Format(), "Rp 1.000.000.000.000,00"; got != want {
		t.Fatalf("rollover Format() = %q, want %q", got, want)
	}
}

func TestMoneyParsingAndFormatting(t *testing.T) {
	tests := []struct {
		raw     string
		cur     Currency
		wantAmt int64
		wantFmt string
		wantErr bool
	}{
		{"0", CurrencyIDR, 0, "Rp 0,00", false},
		{"1500000", CurrencyIDR, 150_000_000, "Rp 1.500.000,00", false},
		{"1234.5", CurrencyUSD, 123_450, "$1,234.50", false},
		{"-42.05", CurrencySGD, -4_205, "-S$42.05", false},
		{".75", CurrencyUSD, 75, "$0.75", false},
		{"10.123", CurrencyUSD, 0, "", true},     // exceeds 2 minor digits
		{"12.3.4", CurrencyIDR, 0, "", true},     // multiple decimals
		{"abc", CurrencyIDR, 0, "", true},        // non-digit
		{"", CurrencyIDR, 0, "", true},           // empty
		{"100.00", Currency("EUR"), 0, "", true}, // unsupported currency
	}

	for _, tc := range tests {
		got, err := ParseMoney(tc.raw, tc.cur)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseMoney(%q, %q) succeeded (%+v), want error", tc.raw, tc.cur, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseMoney(%q, %q) unexpected error: %v", tc.raw, tc.cur, err)
			continue
		}
		if got.Amount != tc.wantAmt {
			t.Errorf("ParseMoney(%q, %q).Amount = %d, want %d", tc.raw, tc.cur, got.Amount, tc.wantAmt)
		}
		if fmtStr := got.Format(); fmtStr != tc.wantFmt {
			t.Errorf("Format() = %q, want %q", fmtStr, tc.wantFmt)
		}
	}
}

func TestMoneyCheckedArithmeticOverflowAndCurrencyMismatch(t *testing.T) {
	maxM := Money{Amount: math.MaxInt64, Currency: CurrencyIDR}
	oneM := Money{Amount: 1, Currency: CurrencyIDR}
	minM := Money{Amount: math.MinInt64, Currency: CurrencyIDR}
	usdM := Money{Amount: 100, Currency: CurrencyUSD}

	if _, err := maxM.Add(oneM); !errors.Is(err, ErrArithmeticFlow) {
		t.Fatalf("expected ErrArithmeticFlow on MaxInt64+1, got %v", err)
	}
	if _, err := minM.Sub(oneM); !errors.Is(err, ErrArithmeticFlow) {
		t.Fatalf("expected ErrArithmeticFlow on MinInt64-1, got %v", err)
	}
	if _, err := minM.Neg(); !errors.Is(err, ErrArithmeticFlow) {
		t.Fatalf("expected ErrArithmeticFlow on Neg(MinInt64), got %v", err)
	}
	if _, err := maxM.MulInt64(2); !errors.Is(err, ErrArithmeticFlow) {
		t.Fatalf("expected ErrArithmeticFlow on MaxInt64*2, got %v", err)
	}
	if _, err := oneM.Add(usdM); !errors.Is(err, ErrCurrencyMismatch) {
		t.Fatalf("expected ErrCurrencyMismatch on IDR+USD, got %v", err)
	}
	if _, err := oneM.Sub(usdM); !errors.Is(err, ErrCurrencyMismatch) {
		t.Fatalf("expected ErrCurrencyMismatch on IDR-USD, got %v", err)
	}
}
