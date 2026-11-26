package sphincs

import (
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

func TestStreebog256(t *testing.T) {
	params := parameters.MakeSphincsPlusStreebog256fSimple(true)

	message := []byte("Test document")

	sk, pk := Spx_keygen(params)
	signature := Spx_sign(params, message, sk)

	t.Run("ValidSignature", func(t *testing.T) {
		if !Spx_verify(params, message, signature, pk) {
			t.Fatal("Valid signature rejected")
		}
	})

	t.Run("ModifiedMessage", func(t *testing.T) {
		modified := append([]byte(nil), message...)
		modified[0] ^= 0x01

		if Spx_verify(params, modified, signature, pk) {
			t.Fatal("Modified message accepted")
		}
	})

	t.Run("WrongPublicKey", func(t *testing.T) {
		_, wrongPK := Spx_keygen(params)

		if Spx_verify(params, message, signature, wrongPK) {
			t.Fatal("Wrong public key accepted")
		}
	})

	t.Run("ModifiedSignature", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		data = append([]byte(nil), data...)
		data[len(data)/2] ^= 0x01

		modified, err := DeserializeSignature(params, data)
		if err != nil {
			t.Fatal(err)
		}

		if Spx_verify(params, message, modified, pk) {
			t.Fatal("Modified signature accepted")
		}
	})

	t.Run("SignatureSerialization", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		restored, err := DeserializeSignature(params, data)
		if err != nil {
			t.Fatal(err)
		}

		if !Spx_verify(params, message, restored, pk) {
			t.Fatal("Restored signature rejected")
		}
	})

	t.Run("InvalidSignatureLength", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		_, err = DeserializeSignature(
			params, data[:len(data)-1],
		)

		if err == nil {
			t.Fatal("Truncated signature accepted")
		}
	})

	t.Run("KeySizes", func(t *testing.T) {
		pkBytes, err := pk.SerializePK()
		if err != nil {
			t.Fatal(err)
		}

		skBytes, err := sk.SerializeSK()
		if err != nil {
			t.Fatal(err)
		}

		if len(pkBytes) != 64 {
			t.Fatalf("Public key size: %d", len(pkBytes))
		}

		if len(skBytes) != 128 {
			t.Fatalf("Secret key size: %d", len(skBytes))
		}
	})

	t.Run("SignatureSize", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		if len(data) != 49856 {
			t.Fatalf("Signature size: %d", len(data))
		}
	})
}

func TestStreebog512(t *testing.T) {
	params := parameters.MakeSphincsPlusStreebog512fSimple(true)

	message := []byte("Test document")

	sk, pk := Spx_keygen(params)
	signature := Spx_sign(params, message, sk)

	t.Run("ValidSignature", func(t *testing.T) {
		if !Spx_verify(params, message, signature, pk) {
			t.Fatal("Valid signature rejected")
		}
	})

	t.Run("ModifiedMessage", func(t *testing.T) {
		modified := append([]byte(nil), message...)
		modified[0] ^= 0x01

		if Spx_verify(params, modified, signature, pk) {
			t.Fatal("Modified message accepted")
		}
	})

	t.Run("WrongPublicKey", func(t *testing.T) {
		_, wrongPK := Spx_keygen(params)

		if Spx_verify(params, message, signature, wrongPK) {
			t.Fatal("Wrong public key accepted")
		}
	})

	t.Run("ModifiedSignature", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		data = append([]byte(nil), data...)
		data[len(data)/2] ^= 0x01

		modified, err := DeserializeSignature(params, data)
		if err != nil {
			t.Fatal(err)
		}

		if Spx_verify(params, message, modified, pk) {
			t.Fatal("Modified signature accepted")
		}
	})

	t.Run("SignatureSerialization", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		restored, err := DeserializeSignature(params, data)
		if err != nil {
			t.Fatal(err)
		}

		if !Spx_verify(params, message, restored, pk) {
			t.Fatal("Restored signature rejected")
		}
	})

	t.Run("InvalidSignatureLength", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		_, err = DeserializeSignature(
			params, data[:len(data)-1],
		)

		if err == nil {
			t.Fatal("Truncated signature accepted")
		}
	})

	t.Run("KeySizes", func(t *testing.T) {
		pkBytes, err := pk.SerializePK()
		if err != nil {
			t.Fatal(err)
		}

		skBytes, err := sk.SerializeSK()
		if err != nil {
			t.Fatal(err)
		}

		if len(pkBytes) != 128 {
			t.Fatalf("Public key size: %d", len(pkBytes))
		}

		if len(skBytes) != 256 {
			t.Fatalf("Secret key size: %d", len(skBytes))
		}
	})

	t.Run("SignatureSize", func(t *testing.T) {
		data, err := signature.SerializeSignature()
		if err != nil {
			t.Fatal(err)
		}

		if len(data) != 169344 {
			t.Fatalf("Signature size: %d", len(data))
		}
	})
}
