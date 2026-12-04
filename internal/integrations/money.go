package integrations

import (
	"errors"
	"math/big"
	"strings"
)

// Money is an exact decimal amount. Amount permits at most 20 digits in total and six
// fractional digits, mirroring numeric(20,6); binary floating point is never used.
type Money struct {
	Amount   string
	Currency string
}

func (m Money) ValidatePositive() error {
	canonical, err := CanonicalAmount(m.Amount)
	if err != nil || canonical == "0" || !validCurrency(m.Currency) {
		return errors.New("invalid exact monetary amount")
	}
	return nil
}

func (m Money) Equal(other Money) bool {
	left, leftErr := CanonicalAmount(m.Amount)
	right, rightErr := CanonicalAmount(other.Amount)
	return leftErr == nil && rightErr == nil && left == right && m.Currency == other.Currency
}

func CanonicalAmount(amount string) (string, error) {
	if amount == "" || strings.TrimSpace(amount) != amount || strings.HasPrefix(amount, "-") || strings.HasPrefix(amount, "+") {
		return "", errors.New("invalid decimal")
	}
	parts := strings.Split(amount, ".")
	if len(parts) > 2 || parts[0] == "" || (len(parts) == 2 && (parts[1] == "" || len(parts[1]) > 6)) {
		return "", errors.New("invalid decimal")
	}
	digits := parts[0]
	if len(parts) == 2 {
		digits += parts[1]
	}
	if len(digits) > 20 {
		return "", errors.New("invalid decimal")
	}
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return "", errors.New("invalid decimal")
		}
	}
	integer := strings.TrimLeft(parts[0], "0")
	if integer == "" {
		integer = "0"
	}
	if len(integer) > 14 {
		return "", errors.New("invalid decimal")
	}
	if len(parts) == 1 {
		return integer, nil
	}
	fraction := strings.TrimRight(parts[1], "0")
	if fraction == "" {
		return integer, nil
	}
	return integer + "." + fraction, nil
}

func MultiplyMoney(money Money, multiplier uint32) (Money, error) {
	if err := money.ValidatePositive(); err != nil || multiplier == 0 {
		return Money{}, errors.New("invalid money multiplication")
	}
	parts := strings.Split(money.Amount, ".")
	scale := 0
	digits := parts[0]
	if len(parts) == 2 {
		scale = len(parts[1])
		digits += parts[1]
	}
	integer := new(big.Int)
	if _, ok := integer.SetString(digits, 10); !ok {
		return Money{}, errors.New("invalid money multiplication")
	}
	integer.Mul(integer, new(big.Int).SetUint64(uint64(multiplier)))
	value := integer.String()
	if scale > 0 {
		if len(value) <= scale {
			value = strings.Repeat("0", scale-len(value)+1) + value
		}
		value = value[:len(value)-scale] + "." + value[len(value)-scale:]
	}
	canonical, err := CanonicalAmount(value)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: canonical, Currency: money.Currency}, nil
}

func validCurrency(currency string) bool {
	if len(currency) != 3 {
		return false
	}
	for _, character := range currency {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}
