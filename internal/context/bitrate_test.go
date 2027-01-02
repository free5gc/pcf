package context

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestConvertBitRateToKbpsDecimalUnits(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  float64
	}{
		{"1 bps", 0.001},
		{"1000 bps", 1},
		{"1000 Kbps", 1000},
		{"1 Mbps", 1000},
		{"1.5 Mbps", 1500},
		{"1.001 Mbps", 1001},
		{"1e3 bps", 1},
		{"1 Gbps", 1_000_000},
		{"1 Tbps", 1_000_000_000},
	} {
		got, err := ConvertBitRateToKbps(tc.input)
		if err != nil || got != tc.want {
			t.Errorf("ConvertBitRateToKbps(%q) = (%v, %v), want (%v, nil)", tc.input, got, err, tc.want)
		}
	}
}

func TestConvertBitRateToKbpsInvalidInput(t *testing.T) {
	for _, input := range []string{"1Mbps", "1 Mibps", "invalid Mbps"} {
		got, err := ConvertBitRateToKbps(input)
		if err == nil || got != 0 {
			t.Errorf("ConvertBitRateToKbps(%q) = (%v, %v), want (0, error)", input, got, err)
		}
	}
	mantissa := "0." + strings.Repeat("0", 99999) + "1"
	for i, input := range []string{
		"1e309 bps", mantissa + "e100309 Kbps", mantissa + "e100309 bps",
		mantissa + "e100000000000000000000 bps",
	} {
		got, err := ConvertBitRateToKbps(input)
		if got != 0 || !errors.Is(err, strconv.ErrRange) {
			t.Errorf("overflow case %d: got (%v, %.80v), want (0, range error)", i, got, err)
		}
	}
}

func TestDecimalGBRReleaseAndReservation(t *testing.T) {
	remaining := 4096.0
	IncreaseRamainBitRate(&remaining, "1 Mbps")
	if remaining != 5096 {
		t.Fatalf("remaining GBR after releasing 1 Mbps = %v Kbps, want 5096", remaining)
	}

	if err := DecreaseRamainBitRate(&remaining, "1000 Kbps"); err != nil {
		t.Fatal(err)
	}
	if remaining != 4096 {
		t.Errorf("remaining GBR after reserving 1000 Kbps = %v Kbps, want 4096", remaining)
	}
}

func TestEquivalentDecimalBitRates(t *testing.T) {
	for _, input := range []string{
		"1001 bps", "1001e0 bps", "1.001E+3 bps", "1.001 Kbps",
		"0.001001 Mbps", "0.000001001 Gbps", "0.000000001001 Tbps",
		"1001e-3 Kbps", "1001e-6 Mbps", "1001e-9 Gbps", "1001e-12 Tbps",
	} {
		got, err := ConvertBitRateToKbps(input)
		if err != nil || got != 1.001 {
			t.Errorf("ConvertBitRateToKbps(%q) = (%.17g, %v), want (1.001, nil)", input, got, err)
		}
	}
}

func TestDecimalGBRReservationAtLimit(t *testing.T) {
	limit, err := ConvertBitRateToKbps("1.001 Kbps")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"1001 bps", "1001e0 bps"} {
		remaining := limit
		if err := DecreaseRamainBitRate(&remaining, input); err != nil {
			t.Errorf("reserving %q: %v", input, err)
		} else if remaining != 0 {
			t.Errorf("remaining GBR after reserving %q = %v Kbps, want 0", input, remaining)
		}
	}
}

func TestConvertBitRateToKbpsScaledOverflow(t *testing.T) {
	input := "179769313486231581" + strings.Repeat("0", 282) + " Tbps"
	got, err := ConvertBitRateToKbps(input)
	if err != nil || !math.IsInf(got, 1) {
		t.Errorf("scaled overflow = (%v, %v), want (+Inf, nil)", got, err)
	}
}

func TestConvertBitRateToKbpsLargeExponent(t *testing.T) {
	input := "0." + strings.Repeat("0", 99990) + "1e99991 Tbps"
	got, err := ConvertBitRateToKbps(input)
	if err != nil || got != 1_000_000_000 {
		t.Fatalf("large exponent conversion = (%v, %v), want (1000000000, nil)", got, err)
	}
}

func TestConvertBitRateToKbpsLongSignificand(t *testing.T) {
	longRate := "10000000000000001111" + strings.Repeat("0", 780) + "e-808 Tbps"
	want := math.Nextafter(1, 2)
	for _, input := range []string{longRate, "1.0000000000000001111 Kbps"} {
		got, err := ConvertBitRateToKbps(input)
		if err != nil || got != want {
			t.Errorf("ConvertBitRateToKbps(%q) = (%.17g, %v), want (%.17g, nil)", input, got, err, want)
		}
	}
}

func TestDecimalGBRLargeExponentAtLimit(t *testing.T) {
	mantissa := "0." + strings.Repeat("0", 99999) + "1"
	request := mantissa + "e100003 bps"
	remaining, err := ConvertBitRateToKbps(mantissa + "e100000 Kbps")
	if err != nil || remaining != 1 {
		t.Fatalf("Kbps limit = (%v, %v), want (1, nil)", remaining, err)
	}
	got, err := ConvertBitRateToKbps(request)
	if err != nil || got != 1 {
		t.Fatalf("bps request in Kbps = (%v, %v), want (1, nil)", got, err)
	}
	if err := DecreaseRamainBitRate(&remaining, request); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Errorf("remaining GBR = %v Kbps, want 0", remaining)
	}
}

func TestConvertBitRateToKbpsOffsettingExponent(t *testing.T) {
	input := "1" + strings.Repeat("0", 100000) + "e-100000 Mbps"
	got, err := ConvertBitRateToKbps(input)
	if err != nil || got != 1000 {
		t.Fatalf("offsetting exponent = (%v, %.80v), want (1000, nil)", got, err)
	}
}

func TestHexBitRateEquivalence(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  float64
	}{
		{"0x3e9p0 bps", 1.001},
		{"0x20000000000001p0 Mbps", 9_007_199_254_740_993_000},
		{"0x1p-1075 Mbps", 500 * math.SmallestNonzeroFloat64},
	} {
		got, err := ConvertBitRateToKbps(tc.input)
		if err != nil || got != tc.want {
			t.Errorf("%q = (%.17g, %v), want (%.17g, nil)", tc.input, got, err, tc.want)
		}
	}
}

func TestHexGBRReservationAtDecimalLimit(t *testing.T) {
	remaining, err := ConvertBitRateToKbps("1001 bps")
	if err != nil || remaining != 1.001 {
		t.Fatalf("decimal limit = (%v, %v), want (1.001, nil)", remaining, err)
	}
	if err := DecreaseRamainBitRate(&remaining, "0x3e9p0 bps"); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Errorf("remaining GBR = %v Kbps, want 0", remaining)
	}
}

func TestHexPaddedGBRReservation(t *testing.T) {
	request := "0x3e9." + strings.Repeat("0", 2_500_001) + "p0 bps"
	remaining, err := ConvertBitRateToKbps("1001 bps")
	if err != nil || remaining != 1.001 {
		t.Fatalf("decimal limit = (%v, %v), want (1.001, nil)", remaining, err)
	}
	got, err := ConvertBitRateToKbps(request)
	if err != nil || got != remaining {
		t.Errorf("padded hexadecimal rate = (%.17g, %v), want (%.17g, nil)", got, err, remaining)
	}
	if err := DecreaseRamainBitRate(&remaining, request); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Errorf("remaining GBR = %v Kbps, want 0", remaining)
	}
}

func TestHexBitRateRange(t *testing.T) {
	input := "0x0." + strings.Repeat("0", 2499) + "1p100000 Kbps"
	if got, err := ConvertBitRateToKbps(input); got != 0 || !errors.Is(err, strconv.ErrRange) {
		t.Errorf("original overflow = (%v, %.80v), want (0, range error)", got, err)
	}
	if got, err := ConvertBitRateToKbps("0x1p1023 Mbps"); err != nil || !math.IsInf(got, 1) {
		t.Errorf("scaled overflow = (%v, %v), want (+Inf, nil)", got, err)
	}
	input = "0x1" + strings.Repeat("0", 25000) + "p-100000 Mbps"
	if got, err := ConvertBitRateToKbps(input); err != nil || got != 1000 {
		t.Errorf("offsetting exponent = (%v, %.80v), want (1000, nil)", got, err)
	}
}
