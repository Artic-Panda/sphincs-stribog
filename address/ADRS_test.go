package address

import "testing"

func TestTreeAddressRoundTrip(t *testing.T) {
	var a ADRS
	for _, value := range []uint64{0, 1, 0x12345678, 0x123456789abcde} {
		a.SetTreeAddress(value)
		if got := a.GetTreeAddress(); got != int(value) {
			t.Fatalf("address %x: got %x", value, got)
		}
	}
}
