package keystore

import (
	"bytes"
	"crypto/pbkdf2"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/deckhouse/gogost/v6/gost34112012512"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()

	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// Контрольный пример PBKDF2 из RFC 9337.
// Тестовые параметры не используются для хранения ключей.
func TestPBKDF2Vector(t *testing.T) {

	expected := decodeHex(t,
		"e52deb9a2d2aaff4e2ac9d47a41f34c2"+
			"0376591c67807f0477e32549dc341bc7"+
			"867c09841b6d58e29d0347c996301d55"+
			"df0d34e47cf68f4e3c2cdaf1d9ab86c3",
	)

	result, err := pbkdf2.Key(
		gost34112012512.New,
		"password",
		[]byte("salt"),
		4096,
		64,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(result, expected) {
		t.Fatalf("PBKDF2 vector mismatch: %x", result)
	}
}

// Контрольный пример Кузнечик-MGM.
// RFC 9058, Appendix A.1.1.
func TestMGMVector(t *testing.T) {

	key := decodeHex(t,
		"8899aabbccddeeff0011223344556677"+
			"fedcba98765432100123456789abcdef",
	)

	nonce := decodeHex(t,
		"1122334455667700ffeeddccbbaa9988",
	)

	aad := decodeHex(t,
		"02020202020202020101010101010101"+
			"04040404040404040303030303030303"+
			"ea0505050505050505",
	)

	plaintext := decodeHex(t,
		"1122334455667700ffeeddccbbaa9988"+
			"00112233445566778899aabbcceeff0a"+
			"112233445566778899aabbcceeff0a00"+
			"2233445566778899aabbcceeff0a0011"+
			"aabbcc",
	)

	expected := decodeHex(t,
		"a9757b8147956e9055b8a33de89f42fc"+
			"8075d2212bf9fd5bd3f7069aadc16b39"+
			"497ab15915a6ba85936b5d0ea9f6851c"+
			"c60c14d4d3f883d0ab94420695c76deb"+
			"2c7552"+
			"cf5d656f40c34f5c46e8bb0e29fcdb4c",
	)

	aead, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}

	result := aead.Seal(
		nil, nonce, plaintext, aad,
	)

	if !bytes.Equal(result, expected) {
		t.Fatalf("MGM vector mismatch: %x", result)
	}

	restored, err := aead.Open(
		nil, nonce, result, aad,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(restored, plaintext) {
		t.Fatal("MGM plaintext mismatch")
	}
}

func TestPrivateKeyContainer(t *testing.T) {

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

	defer clear(keys.PrivateKey)

	// Пароль используется только в тестах.
	password := "Test-Password-2026!"

	data, err := Encrypt(
		keys.PrivateKey,
		password,
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != PrivateKeyContainerSize {
		t.Fatalf("unexpected container size: %d", len(data))
	}

	t.Run("RoundTrip", func(t *testing.T) {

		restored, err := Decrypt(data, password)
		if err != nil {
			t.Fatal(err)
		}

		defer clear(restored)

		if !bytes.Equal(restored, keys.PrivateKey) {
			t.Fatal("private key mismatch")
		}

		publicKey, err := PublicKeyFromPrivate(restored)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(publicKey, keys.PublicKey) {
			t.Fatal("public key mismatch")
		}
	})

	t.Run("WrongPassword", func(t *testing.T) {

		_, err := Decrypt(
			data,
			"Incorrect-Password!",
		)

		if !errors.Is(err, ErrAuthentication) {
			t.Fatal("wrong password not rejected")
		}
	})

	t.Run("RandomizedEncryption", func(t *testing.T) {

		second, err := Encrypt(
			keys.PrivateKey,
			password,
		)
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Equal(data, second) {
			t.Fatal("identical encrypted containers")
		}

		if bytes.Equal(
			data[saltOffset:nonceOffset],
			second[saltOffset:nonceOffset],
		) {
			t.Fatal("salt was reused")
		}

		if bytes.Equal(
			data[nonceOffset:ciphertextOffset],
			second[nonceOffset:ciphertextOffset],
		) {
			t.Fatal("nonce was reused")
		}
	})

	t.Run("TamperedAuthenticatedData", func(t *testing.T) {

		tests := []struct {
			name   string
			offset int
		}{
			{"KeyID", 8},
			{"Salt", saltOffset},
			{"Nonce", nonceOffset + 1},
			{"Ciphertext", ciphertextOffset},
			{"Tag", len(data) - 1},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {

				modified := bytes.Clone(data)
				modified[tc.offset] ^= 1

				_, err := Decrypt(modified, password)

				if !errors.Is(err, ErrAuthentication) {
					t.Fatal("modified container accepted")
				}
			})
		}
	})

	t.Run("InvalidHeader", func(t *testing.T) {

		tests := []struct {
			name   string
			offset int
		}{
			{"Magic", 0},
			{"Version", 4},
			{"Type", 5},
			{"Algorithm", 7},
			{"Length", 43},
			{"Iterations", iterationsOffset},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {

				modified := bytes.Clone(data)
				modified[tc.offset] ^= 1

				if _, err := Decrypt(
					modified, password,
				); err == nil {
					t.Fatal("invalid header accepted")
				}
			})
		}
	})

	t.Run("InvalidNonce", func(t *testing.T) {

		modified := bytes.Clone(data)
		modified[nonceOffset] |= 0x80

		if _, err := Decrypt(
			modified, password,
		); err == nil {
			t.Fatal("invalid nonce accepted")
		}
	})

	t.Run("TruncatedContainer", func(t *testing.T) {

		if _, err := Decrypt(
			data[:len(data)-1],
			password,
		); err == nil {
			t.Fatal("truncated container accepted")
		}
	})

	t.Run("TrailingData", func(t *testing.T) {

		modified := append(bytes.Clone(data), 0)

		if _, err := Decrypt(
			modified, password,
		); err == nil {
			t.Fatal("trailing data accepted")
		}
	})

	t.Run("ShortPassword", func(t *testing.T) {

		if _, err := Encrypt(
			keys.PrivateKey, "123",
		); err == nil {
			t.Fatal("short password accepted")
		}
	})

	t.Run("InvalidPrivateKey", func(t *testing.T) {

		if _, err := Encrypt(
			[]byte{1, 2, 3}, password,
		); err == nil {
			t.Fatal("invalid key accepted")
		}
	})

	t.Run("SignAfterDecryption", func(t *testing.T) {

		restored, err := Decrypt(data, password)
		if err != nil {
			t.Fatal(err)
		}

		defer clear(restored)

		document := []byte("Test contract document")

		message, err := container.SigningMessage(
			document,
			keys.PublicKey,
		)
		if err != nil {
			t.Fatal(err)
		}

		signature, err := engine.Sign(
			message,
			restored,
		)
		if err != nil {
			t.Fatal(err)
		}

		valid, err := engine.Verify(
			message,
			signature,
			keys.PublicKey,
		)

		if err != nil || !valid {
			t.Fatal("restored key cannot sign documents")
		}
	})
}

func BenchmarkPBKDF2Streebog512(b *testing.B) {

	salt := bytes.Repeat([]byte{0x11}, SaltSize)

	password := "Benchmark-Password-2026!"

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {

		key, err := deriveKey(password, salt)

		if err != nil {
			b.Fatal(err)
		}

		clear(key)
	}
}
