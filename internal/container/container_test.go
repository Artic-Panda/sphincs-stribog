package container

import (
	"bytes"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

func TestPublicKeyContainer(t *testing.T) {

	publicKey := bytes.Repeat(
		[]byte{0x11},
		cryptoengine.PublicKeySize,
	)

	data, err := EncodePublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != PublicKeyContainerSize {
		t.Fatalf("unexpected size: %d", len(data))
	}

	restored, err := DecodePublicKey(data)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(publicKey, restored) {
		t.Fatal("public key mismatch")
	}

	// Проверка независимости областей памяти.
	data[HeaderSize] ^= 1

	if !bytes.Equal(publicKey, restored) {
		t.Fatal("decoded key shares input memory")
	}

	// Изменение открытого ключа должно
	// приводить к несовпадению KeyID.
	if _, err := DecodePublicKey(data); err == nil {
		t.Fatal("modified public key accepted")
	}
}

func TestKeyID(t *testing.T) {

	first := bytes.Repeat(
		[]byte{0x11},
		cryptoengine.PublicKeySize,
	)

	second := bytes.Clone(first)
	second[0] ^= 1

	id1, err := KeyIDFor(first)
	if err != nil {
		t.Fatal(err)
	}

	id2, err := KeyIDFor(first)
	if err != nil {
		t.Fatal(err)
	}

	id3, err := KeyIDFor(second)
	if err != nil {
		t.Fatal(err)
	}

	if id1 != id2 {
		t.Fatal("key ID is not deterministic")
	}

	if id1 == id3 {
		t.Fatal("different keys have equal IDs")
	}
}

func TestInvalidContainers(t *testing.T) {

	publicKey := make(
		[]byte,
		cryptoengine.PublicKeySize,
	)

	data, err := EncodePublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		offset int
	}{
		{"InvalidMagic", 0},
		{"InvalidVersion", 4},
		{"InvalidType", 5},
		{"InvalidAlgorithm", 7},
		{"InvalidKeyID", 8},
		{"InvalidLength", 43},
		{"ModifiedPayload", HeaderSize},
	}

	for _, tc := range tests {

		t.Run(tc.name, func(t *testing.T) {

			modified := bytes.Clone(data)
			modified[tc.offset] ^= 1

			if _, err := DecodePublicKey(modified); err == nil {
				t.Fatal("invalid container accepted")
			}
		})
	}

	t.Run("TruncatedHeader", func(t *testing.T) {
		if _, err := DecodePublicKey(data[:10]); err == nil {
			t.Fatal("truncated header accepted")
		}
	})

	t.Run("TruncatedPayload", func(t *testing.T) {
		if _, err := DecodePublicKey(data[:len(data)-1]); err == nil {
			t.Fatal("truncated payload accepted")
		}
	})

	t.Run("TrailingData", func(t *testing.T) {
		modified := append(bytes.Clone(data), 0)

		if _, err := DecodePublicKey(modified); err == nil {
			t.Fatal("trailing data accepted")
		}
	})

	t.Run("WrongContainerType", func(t *testing.T) {
		if _, _, err := DecodeSignature(data); err == nil {
			t.Fatal("public key accepted as signature")
		}
	})
}

func TestSignatureContainer(t *testing.T) {

	publicKey := bytes.Repeat(
		[]byte{0x11},
		cryptoengine.PublicKeySize,
	)

	signature := bytes.Repeat(
		[]byte{0x22},
		cryptoengine.SignatureSize,
	)

	data, err := EncodeSignature(signature, publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != SignatureContainerSize {
		t.Fatalf("unexpected size: %d", len(data))
	}

	restored, id, err := DecodeSignature(data)
	if err != nil {
		t.Fatal(err)
	}

	expectedID, err := KeyIDFor(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if id != expectedID {
		t.Fatal("key ID mismatch")
	}

	if !bytes.Equal(signature, restored) {
		t.Fatal("signature mismatch")
	}

	t.Run("InvalidSignatureSize", func(t *testing.T) {

		_, err := EncodeSignature(
			signature[:len(signature)-1],
			publicKey,
		)

		if err == nil {
			t.Fatal("invalid signature size accepted")
		}
	})
}

func TestSigningMessage(t *testing.T) {

	publicKey := make(
		[]byte,
		cryptoengine.PublicKeySize,
	)

	document := []byte("Test document")

	first, err := SigningMessage(document, publicKey)
	if err != nil {
		t.Fatal(err)
	}

	second, err := SigningMessage(document, publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(first, second) {
		t.Fatal("signing message is not deterministic")
	}

	modified := bytes.Clone(document)
	modified[0] ^= 1

	third, err := SigningMessage(modified, publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(first, third) {
		t.Fatal("document modification not reflected")
	}

	wrongKey := bytes.Clone(publicKey)
	wrongKey[0] ^= 1

	fourth, err := SigningMessage(document, wrongKey)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(first, fourth) {
		t.Fatal("key modification not reflected")
	}
}

func TestContainerIntegration(t *testing.T) {

	engine, err := cryptoengine.New(
		cryptoengine.DefaultWorkers,
	)
	if err != nil {
		t.Fatal(err)
	}

	keys, err := engine.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	document := []byte("Test contract document")

	// Формирование данных для подписания.
	message, err := SigningMessage(
		document,
		keys.PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Формирование электронной подписи.
	signature, err := engine.Sign(
		message,
		keys.PrivateKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Создание контейнеров.
	publicContainer, err := EncodePublicKey(
		keys.PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	signatureContainer, err := EncodeSignature(
		signature,
		keys.PublicKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Имитация получения контейнеров
	// другой стороной электронного документооборота.
	verify := func(
		document []byte,
		publicData []byte,
		signatureData []byte,
	) (bool, error) {

		publicKey, err := DecodePublicKey(publicData)
		if err != nil {
			return false, err
		}

		signature, id, err := DecodeSignature(
			signatureData,
		)
		if err != nil {
			return false, err
		}

		expectedID, err := KeyIDFor(publicKey)
		if err != nil {
			return false, err
		}

		if id != expectedID {
			return false, nil
		}

		message, err := SigningMessage(
			document,
			publicKey,
		)
		if err != nil {
			return false, err
		}

		return engine.Verify(
			message,
			signature,
			publicKey,
		)
	}

	t.Run("ValidDocument", func(t *testing.T) {

		valid, err := verify(
			document,
			publicContainer,
			signatureContainer,
		)

		if err != nil || !valid {
			t.Fatalf("verification failed: %v", err)
		}
	})

	t.Run("ModifiedDocument", func(t *testing.T) {

		modified := bytes.Clone(document)
		modified[0] ^= 1

		valid, err := verify(
			modified,
			publicContainer,
			signatureContainer,
		)

		if err != nil || valid {
			t.Fatal("modified document not rejected")
		}
	})

	t.Run("ModifiedSignature", func(t *testing.T) {

		modified := bytes.Clone(signatureContainer)
		modified[len(modified)/2] ^= 1

		valid, err := verify(
			document,
			publicContainer,
			modified,
		)

		if err != nil || valid {
			t.Fatal("modified signature not rejected")
		}
	})

	t.Run("ModifiedKeyID", func(t *testing.T) {

		modified := bytes.Clone(signatureContainer)
		modified[8] ^= 1

		valid, err := verify(
			document,
			publicContainer,
			modified,
		)

		if err != nil || valid {
			t.Fatal("modified key ID not rejected")
		}
	})

	t.Run("WrongPublicKey", func(t *testing.T) {

		wrongKeys, err := engine.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}

		wrongContainer, err := EncodePublicKey(
			wrongKeys.PublicKey,
		)
		if err != nil {
			t.Fatal(err)
		}

		valid, err := verify(
			document,
			wrongContainer,
			signatureContainer,
		)

		if err != nil || valid {
			t.Fatal("wrong public key not rejected")
		}
	})
}
