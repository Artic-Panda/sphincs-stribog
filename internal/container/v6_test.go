package container

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/deckhouse/gogost/v6/gost34112012256"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

func TestV6RejectLegacyContainers(t *testing.T) {
	// Synthetic public key and signature payloads exercise the format gate;
	// they are not genuine cryptographic keys or signatures.
	raw := make([]byte, cryptoengine.PublicKeySize)
	h := gost34112012256.New()
	h.Write([]byte(keyIDDomain))
	h.Write([]byte{0, 1})
	h.Write(raw)
	var oldID KeyID
	copy(oldID[:], h.Sum(nil))
	newID, err := KeyIDFor(raw)
	if err != nil || oldID == newID || AlgorithmCode != 2 || SignatureContainerSize != 172588 {
		t.Fatal("unexpected V6 domain or sizes")
	}
	oldPub := encode(TypePublicKey, oldID, raw)
	binary.BigEndian.PutUint16(oldPub[6:8], 1)
	if _, err := DecodePublicKey(oldPub); !errors.Is(err, ErrLegacyAlgorithm) {
		t.Fatalf("V4 public key not rejected: %v", err)
	}
	oldSig := encode(TypeSignature, oldID, make([]byte, 169344))
	binary.BigEndian.PutUint16(oldSig[6:8], 1)
	if _, _, err := DecodeSignature(oldSig); !errors.Is(err, ErrLegacyAlgorithm) {
		t.Fatalf("V4 signature not rejected: %v", err)
	}
	relabelled := bytes.Clone(oldSig)
	binary.BigEndian.PutUint16(relabelled[6:8], AlgorithmCode)
	if _, _, err := DecodeSignature(relabelled); err == nil {
		t.Fatal("relabelled V4 signature accepted")
	}
	newPub, err := EncodePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(newPub[6:8]) != 2 {
		t.Fatal("wrong V6 header")
	}
	if _, err := DecodePublicKey(newPub); err != nil {
		t.Fatal(err)
	}
}
