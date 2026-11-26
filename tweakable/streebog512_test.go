package tweakable

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestStreebog512HMAC(t *testing.T) {
	key, err := hex.DecodeString(
		"000102030405060708090a0b0c0d0e0f" +
			"101112131415161718191a1b1c1d1e1f",
	)
	if err != nil {
		t.Fatal(err)
	}

	message, err := hex.DecodeString(
		"0126bdb87800af214341456563780100",
	)
	if err != nil {
		t.Fatal(err)
	}

	expected := "a59bab22ecae19c65fbde6e5f4e9f5d8" +
		"549d31f037f9df9b905500e171923a77" +
		"3d5f1530f2ed7e964cb2eedc29e9ad2f" +
		"3afe93b2814f79f5000ffc0366c251e6"

	result := streebog512HMAC(key, message)

	if hex.EncodeToString(result) != expected {
		t.Fatalf(
			"HMAC mismatch\nExpected: %s\nActual:   %x",
			expected, result,
		)
	}
}

func TestStreebog512MGF1(t *testing.T) {
	seed := []byte("Test seed")

	lengths := []int{0, 1, 49, 64, 65, 128, 129}

	for _, length := range lengths {
		first := mgf1Streebog512(seed, length)
		second := mgf1Streebog512(seed, length)

		if len(first) != length {
			t.Fatalf(
				"Expected length %d, got %d",
				length, len(first),
			)
		}

		if !bytes.Equal(first, second) {
			t.Fatal("MGF1 is not deterministic")
		}
	}

	first := mgf1Streebog512(seed, 49)
	changed := mgf1Streebog512(
		[]byte("Changed seed"), 49,
	)

	if bytes.Equal(first, changed) {
		t.Fatal("Different seeds produced equal results")
	}
}
