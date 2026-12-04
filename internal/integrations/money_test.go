package integrations

import "testing"

func TestCanonicalAmountAndEquality(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"0": "0", "00012": "12", "0012.340000": "12.34", "0.000001": "0.000001", "99999999999999.999999": "99999999999999.999999",
	}
	for input, expected := range tests {
		actual, err := CanonicalAmount(input)
		if err != nil || actual != expected {
			t.Fatalf("CanonicalAmount(%q) = %q, %v; want %q", input, actual, err, expected)
		}
	}
	for _, invalid := range []string{"", "-1", "+1", "1.", ".1", "1.0000001", "100000000000000.00", "1e3", " 1"} {
		if _, err := CanonicalAmount(invalid); err == nil {
			t.Fatalf("CanonicalAmount(%q) unexpectedly succeeded", invalid)
		}
	}
	if !(Money{Amount: "01.230000", Currency: "TRY"}).Equal(Money{Amount: "1.23", Currency: "TRY"}) {
		t.Fatal("canonical equal amounts differed")
	}
	if (Money{Amount: "1.23", Currency: "TRY"}).Equal(Money{Amount: "1.23", Currency: "USD"}) {
		t.Fatal("different currencies compared equal")
	}
}

func TestMultiplyMoneyUsesExactDecimal(t *testing.T) {
	t.Parallel()
	result, err := MultiplyMoney(Money{Amount: "0.012345", Currency: "TRY"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if result.Amount != "0.037035" || result.Currency != "TRY" {
		t.Fatalf("unexpected exact product: %#v", result)
	}
}
