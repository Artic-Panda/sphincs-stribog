package truststore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

func TestTrustStore(t *testing.T) {

	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	publicKey := bytes.Repeat(
		[]byte{0x11},
		cryptoengine.PublicKeySize,
	)

	id, err := container.KeyIDFor(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	data, err := container.EncodePublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("UnknownKey", func(t *testing.T) {

		_, err := store.Lookup(id)

		if !errors.Is(err, ErrUntrustedKey) {
			t.Fatal("unknown key was not rejected")
		}
	})

	t.Run("WrongExpectedID", func(t *testing.T) {

		wrongID := id
		wrongID[0] ^= 1

		err := store.Import(data, wrongID)

		if !errors.Is(err, ErrKeyIDMismatch) {
			t.Fatal("incorrect key ID accepted")
		}
	})

	t.Run("Import", func(t *testing.T) {

		if err := store.Import(data, id); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("Lookup", func(t *testing.T) {

		restored, err := store.Lookup(id)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(restored, publicKey) {
			t.Fatal("public key mismatch")
		}
	})

	t.Run("DuplicateImport", func(t *testing.T) {

		err := store.Import(data, id)

		if !errors.Is(err, os.ErrExist) {
			t.Fatal("existing key was not protected")
		}
	})

	t.Run("InvalidContainer", func(t *testing.T) {

		modified := bytes.Clone(data)
		modified[0] ^= 1

		if err := store.Import(modified, id); err == nil {
			t.Fatal("invalid container accepted")
		}
	})

	t.Run("KeySubstitution", func(t *testing.T) {

		anotherKey := bytes.Clone(publicKey)
		anotherKey[0] ^= 1

		anotherData, err :=
			container.EncodePublicKey(anotherKey)

		if err != nil {
			t.Fatal(err)
		}

		// Имитация подмены файла в хранилище.
		if err := os.WriteFile(
			store.keyPath(id),
			anotherData,
			0600,
		); err != nil {
			t.Fatal(err)
		}

		_, err = store.Lookup(id)

		if !errors.Is(err, ErrKeyIDMismatch) {
			t.Fatal("key substitution not detected")
		}
	})

	t.Run("Remove", func(t *testing.T) {

		if err := store.Remove(id); err != nil {
			t.Fatal(err)
		}

		_, err := store.Lookup(id)

		if !errors.Is(err, ErrUntrustedKey) {
			t.Fatal("removed key is still trusted")
		}
	})
}

func TestParseKeyID(t *testing.T) {

	var original container.KeyID

	original[0] = 0x11
	original[31] = 0xFF

	value := hex.EncodeToString(original[:])

	restored, err := ParseKeyID(value)
	if err != nil {
		t.Fatal(err)
	}

	if original != restored {
		t.Fatal("key ID mismatch")
	}

	for _, value := range []string{
		"",
		"123",
		"invalid",
		"../../file",
	} {
		if _, err := ParseKeyID(value); err == nil {
			t.Fatal("invalid key ID accepted")
		}
	}
}
