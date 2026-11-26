package tweakable

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestStreebog256HMAC(t *testing.T) {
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

	expected := "a1aa5f7de402d7b3d323f2991c8d4534" +
		"013137010a83754fd0af6d7cd4922ed9"

	result := streebog256HMAC(key, message)

	if hex.EncodeToString(result) != expected {
		t.Fatalf(
			"HMAC mismatch\nExpected: %s\nActual:   %x",
			expected, result,
		)
	}
}

func TestStreebog256MGF1(t *testing.T) {
	seed := []byte("Test seed")

	first := mgf1Streebog256(seed, 49)
	second := mgf1Streebog256(seed, 49)

	if len(first) != 49 {
		t.Fatalf("Invalid output length: %d", len(first))
	}

	if !bytes.Equal(first, second) {
		t.Fatal("MGF1 is not deterministic")
	}

	changed := mgf1Streebog256(
		[]byte("Changed seed"), 49,
	)

	if bytes.Equal(first, changed) {
		t.Fatal("Different seeds produced equal results")
	}
}
