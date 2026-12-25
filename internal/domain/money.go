package domain

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

// Currency represents an ISO 4217 currency supported by the ledger.
type Currency string

const (
	CurrencyIDR Currency = "IDR"
	CurrencyUSD Currency = "USD"
	CurrencySGD Currency = "SGD"
)

var (
	ErrInvalidCurrency  = errors.New("invalid or unsupported currency")
	ErrCurrencyMismatch = errors.New("currency mismatch")
	ErrArithmeticFlow   = errors.New("integer arithmetic overflow")
	ErrInvalidMoneyText = errors.New("invalid money decimal string")
)

// Valid reports whether c is a supported currency.
func (c Currency) Valid() bool {
	switch c {
	case CurrencyIDR, CurrencyUSD, CurrencySGD:
		return true
	default:
		return false
	}
}

// MinorDigits returns the number of decimal fractional digits for the currency.
// IDR uses 2 minor digits (sen), USD uses 2 (cents), SGD uses 2 (cents).
func (c Currency) MinorDigits() int {
	return 2
}

// Money represents an exact monetary value in integer minor units (e.g., rupiah-sen or cents).
// Floating-point types are deliberately forbidden anywhere in monetary representation or arithmetic.
type Money struct {
	Amount   int64    `json:"amount_minor"`
	Currency Currency `json:"currency"`
}

// NewMoney constructs a validated Money value from exact minor units.
func NewMoney(amountMinor int64, currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	return Money{Amount: amountMinor, Currency: currency}, nil
}

// ParseMoney parses an exact decimal string (e.g. "999999999999.50", "-1250.05", "10000")
// into exact int64 minor units without using float64.
func ParseMoney(raw string, currency Currency) (Money, error) {
	if !currency.Valid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return Money{}, fmt.Errorf("%w: empty string", ErrInvalidMoneyText)
	}

	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidMoneyText, raw)
	}

	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return Money{}, fmt.Errorf("%w: multiple decimal points in %q", ErrInvalidMoneyText, raw)
	}

	intPart := parts[0]
	fracPart := ""
	if len(parts) == 2 {
		fracPart = parts[1]
	}

	if intPart == "" && fracPart == "" {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidMoneyText, raw)
	}
	if intPart == "" {
		intPart = "0"
	}

	digits := currency.MinorDigits()
	if len(fracPart) > digits {
		return Money{}, fmt.Errorf("%w: precision exceeds %d minor digits in %q", ErrInvalidMoneyText, digits, raw)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return Money{}, fmt.Errorf("%w: non-digit in %q", ErrInvalidMoneyText, raw)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return Money{}, fmt.Errorf("%w: non-digit in %q", ErrInvalidMoneyText, raw)
		}
	}

	for len(fracPart) < digits {
		fracPart += "0"
	}

	combined := intPart + fracPart
	if neg {
		combined = "-" + combined
	}

	v, ok := new(big.Int).SetString(combined, 10)
	if !ok {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidMoneyText, raw)
	}
	if !v.IsInt64() {
		return Money{}, fmt.Errorf("%w: %q exceeds int64 minor-unit bounds", ErrArithmeticFlow, raw)
	}

	return Money{Amount: v.Int64(), Currency: currency}, nil
}

// Add performs overflow-checked addition of two Money values of the same currency.
func (m Money) Add(other Money) (Money, error) {
	if m.Currency != other.Currency {
		return Money{}, fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, m.Currency, other.Currency)
	}
	sum, err := CheckedAddInt64(m.Amount, other.Amount)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: sum, Currency: m.Currency}, nil
}

// Sub performs overflow-checked subtraction (m - other) of two Money values of the same currency.
func (m Money) Sub(other Money) (Money, error) {
	if m.Currency != other.Currency {
		return Money{}, fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, m.Currency, other.Currency)
	}
	diff, err := CheckedSubInt64(m.Amount, other.Amount)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: diff, Currency: m.Currency}, nil
}

// Neg returns the negated monetary value, checking for math.MinInt64 overflow.
func (m Money) Neg() (Money, error) {
	if m.Amount == math.MinInt64 {
		return Money{}, fmt.Errorf("%w: cannot negate MinInt64", ErrArithmeticFlow)
	}
	return Money{Amount: -m.Amount, Currency: m.Currency}, nil
}

// MulInt64 multiplies Money by an exact integer factor with overflow checking via math/big.
func (m Money) MulInt64(factor int64) (Money, error) {
	prod := new(big.Int).Mul(big.NewInt(m.Amount), big.NewInt(factor))
	if !prod.IsInt64() {
		return Money{}, fmt.Errorf("%w: %d * %d", ErrArithmeticFlow, m.Amount, factor)
	}
	return Money{Amount: prod.Int64(), Currency: m.Currency}, nil
}

// IsZero reports whether the monetary amount is zero.
func (m Money) IsZero() bool { return m.Amount == 0 }

// IsPositive reports whether the monetary amount is strictly greater than zero.
func (m Money) IsPositive() bool { return m.Amount > 0 }

// IsNegative reports whether the monetary amount is strictly less than zero.
func (m Money) IsNegative() bool { return m.Amount < 0 }

// BigAmount returns an arbitrary-precision copy of the minor-unit amount.
func (m Money) BigAmount() *big.Int {
	return big.NewInt(m.Amount)
}

// Format renders the exact monetary amount in standard human-readable currency notation.
// IDR uses dot thousands and comma decimals (e.g. "Rp 999.999.999.999,50").
// USD and SGD use comma thousands and dot decimals (e.g. "$1,250.00", "S$1,250.00").
func (m Money) Format() string {
	return FormatMinor(m.Amount, m.Currency)
}

// FormatMinor formats an int64 minor-unit amount for the specified currency without float64.
func FormatMinor(amount int64, currency Currency) string {
	v := big.NewInt(amount)
	return FormatBigMinor(v, currency)
}

// FormatBigMinor formats an arbitrary-precision minor-unit integer for the specified currency.
func FormatBigMinor(amount *big.Int, currency Currency) string {
	if amount == nil {
		amount = big.NewInt(0)
	}
	neg := amount.Sign() < 0
	absVal := new(big.Int).Abs(amount)
	hundred := big.NewInt(100)
	major := new(big.Int)
	minor := new(big.Int)
	major.QuoRem(absVal, hundred, minor)

	var prefix, thouSep, decSep string
	switch currency {
	case CurrencyIDR:
		prefix = "Rp "
		thouSep = "."
		decSep = ","
	case CurrencyUSD:
		prefix = "$"
		thouSep = ","
		decSep = "."
	case CurrencySGD:
		prefix = "S$"
		thouSep = ","
		decSep = "."
	default:
		prefix = string(currency) + " "
		thouSep = ","
		decSep = "."
	}

	grouped := groupDigits(major.String(), thouSep)
	sign := ""
	if neg {
		sign = "-"
	}
	return fmt.Sprintf("%s%s%s%s%02d", sign, prefix, grouped, decSep, minor.Int64())
}

func groupDigits(s, sep string) string {
	n := len(s)
	if n <= 3 {
		return s
	}
	var b strings.Builder
	rem := n % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		b.WriteString(sep)
	}
	for i := rem; i < n; i += 3 {
		if i > rem {
			b.WriteString(sep)
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

// CheckedAddInt64 adds two int64 values and returns ErrArithmeticFlow on overflow.
func CheckedAddInt64(a, b int64) (int64, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, fmt.Errorf("%w: %d + %d", ErrArithmeticFlow, a, b)
	}
	return a + b, nil
}

// CheckedSubInt64 subtracts b from a and returns ErrArithmeticFlow on overflow.
func CheckedSubInt64(a, b int64) (int64, error) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, fmt.Errorf("%w: %d - %d", ErrArithmeticFlow, a, b)
	}
	return a - b, nil
}
