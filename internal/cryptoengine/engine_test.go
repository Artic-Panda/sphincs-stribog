package cryptoengine

import (
	"bytes"
	"testing"
)

func TestEngine(t *testing.T) {

	engine, err := New(DefaultWorkers)
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("Test document")

	keys, err := engine.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	signature, err := engine.Sign(
		message,
		keys.PrivateKey,
	)

	if err != nil {
		t.Fatal(err)
	}

	t.Run("ValidSignature", func(t *testing.T) {

		valid, err := engine.Verify(
			message,
			signature,
			keys.PublicKey,
		)

		if err != nil || !valid {
			t.Fatalf("verification failed: %v", err)
		}
	})

	t.Run("ModifiedDocument", func(t *testing.T) {

		modified := bytes.Clone(message)
		modified[0] ^= 1

		valid, err := engine.Verify(
			modified,
			signature,
			keys.PublicKey,
		)

		if err != nil || valid {
			t.Fatal("modified document not rejected")
		}
	})

	t.Run("ModifiedSignature", func(t *testing.T) {

		modified := bytes.Clone(signature)
		modified[len(modified)/2] ^= 1

		valid, err := engine.Verify(
			message,
			modified,
			keys.PublicKey,
		)

		if err != nil || valid {
			t.Fatal("modified signature not rejected")
		}
	})

	t.Run("WrongPublicKey", func(t *testing.T) {

		wrongKeys, err := engine.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}

		valid, err := engine.Verify(
			message,
			signature,
			wrongKeys.PublicKey,
		)

		if err != nil || valid {
			t.Fatal("wrong public key not rejected")
		}
	})

	t.Run("InvalidPublicKeySize", func(t *testing.T) {

		_, err := engine.Verify(
			message,
			signature,
			[]byte{1, 2, 3},
		)

		if err == nil {
			t.Fatal("invalid public key accepted")
		}
	})

	t.Run("InvalidPrivateKeySize", func(t *testing.T) {

		_, err := engine.Sign(
			message,
			[]byte{1, 2, 3},
		)

		if err == nil {
			t.Fatal("invalid private key accepted")
		}
	})

	t.Run("InvalidSignatureSize", func(t *testing.T) {

		_, err := engine.Verify(
			message,
			signature[:len(signature)-1],
			keys.PublicKey,
		)

		if err == nil {
			t.Fatal("invalid signature accepted")
		}
	})

	t.Run("EmptyDocument", func(t *testing.T) {

		emptySignature, err := engine.Sign(
			nil,
			keys.PrivateKey,
		)

		if err != nil {
			t.Fatal(err)
		}

		valid, err := engine.Verify(
			nil,
			emptySignature,
			keys.PublicKey,
		)

		if err != nil || !valid {
			t.Fatal("empty document verification failed")
		}
	})
}

func TestInvalidWorkers(t *testing.T) {

	for _, workers := range []int{-1, 0, 25, 1000} {

		_, err := New(workers)

		if err == nil {
			t.Fatalf(
				"invalid worker count accepted: %d",
				workers,
			)
		}
	}
}
