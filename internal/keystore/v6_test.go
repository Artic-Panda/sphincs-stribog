package keystore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/deckhouse/gogost/v6/gost34112012256"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

func TestV6RejectLegacyPrivateKey(t *testing.T) {
	// Build an authenticated legacy-format container with synthetic raw data.
	// Fixed salt and nonce are used only for this test fixture.
	const password = "Synthetic-Test-Password"
	raw := make([]byte, cryptoengine.PrivateKeySize)
	defer clear(raw)
	pub, err := PublicKeyFromPrivate(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := gost34112012256.New()
	h.Write([]byte("SPX-KEY-ID-V1\x00"))
	h.Write([]byte{0, 1})
	h.Write(pub)
	header := make([]byte, ciphertextOffset)
	copy(header[:4], container.Magic)
	header[4] = container.Version
	header[5] = container.TypePrivateKey
	binary.BigEndian.PutUint16(header[6:8], 1)
	copy(header[8:40], h.Sum(nil))
	binary.BigEndian.PutUint32(header[40:44], uint32(PayloadSize))
	binary.BigEndian.PutUint32(header[iterationsOffset:saltOffset], Iterations)
	copy(header[saltOffset:nonceOffset], bytes.Repeat([]byte{0x42}, SaltSize))
	copy(header[nonceOffset:ciphertextOffset], bytes.Repeat([]byte{0x24}, NonceSize))
	key, err := deriveKey(password, header[saltOffset:nonceOffset])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	aead, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, header[nonceOffset:ciphertextOffset], raw, header)
	data := append(bytes.Clone(header), ciphertext...)
	if len(data) != PrivateKeyContainerSize {
		t.Fatal("unexpected legacy fixture size")
	}
	if _, err := Decrypt(data, password); !errors.Is(err, container.ErrLegacyAlgorithm) {
		t.Fatalf("legacy key not rejected: %v", err)
	}
	// Relabelling the legacy algorithm and Key ID must invalidate the MGM tag.
	binary.BigEndian.PutUint16(data[6:8], container.AlgorithmCode)
	id, err := container.KeyIDFor(pub)
	if err != nil {
		t.Fatal(err)
	}
	copy(data[8:40], id[:])
	if _, err := Decrypt(data, password); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("relabelled legacy key not rejected: %v", err)
	}
}
