package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

func TestTrustedVerification(t *testing.T) {

	dir := t.TempDir()

	svc, err := New(cryptoengine.DefaultWorkers)
	if err != nil {
		t.Fatal(err)
	}

	store, err := truststore.New(
		filepath.Join(dir, "trusted"),
	)
	if err != nil {
		t.Fatal(err)
	}

	password := "Test-Password-2026!"

	basePath := filepath.Join(dir, "sender")

	documentPath := filepath.Join(dir, "document.txt")
	signaturePath := documentPath + ".spxsig"

	id, err := svc.GenerateKeys(basePath, password)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		documentPath,
		[]byte("Electronic contract"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	err = svc.SignFile(
		documentPath,
		basePath+".spxkey",
		signaturePath,
		password,
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("UntrustedSigner", func(t *testing.T) {

		valid, err := svc.VerifyTrustedFile(
			documentPath,
			signaturePath,
			store,
		)

		if valid || !errors.Is(
			err, truststore.ErrUntrustedKey,
		) {
			t.Fatal("untrusted signer accepted")
		}
	})

	t.Run("ImportTrustedKey", func(t *testing.T) {

		data, err := os.ReadFile(basePath + ".spxpub")
		if err != nil {
			t.Fatal(err)
		}

		if err := store.Import(data, id); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("TrustedSigner", func(t *testing.T) {

		valid, err := svc.VerifyTrustedFile(
			documentPath,
			signaturePath,
			store,
		)

		if err != nil || !valid {
			t.Fatalf("trusted verification failed: %v", err)
		}
	})

	t.Run("ModifiedDocument", func(t *testing.T) {

		modifiedPath := filepath.Join(dir, "modified.txt")

		if err := os.WriteFile(
			modifiedPath,
			[]byte("Modified electronic contract"),
			0600,
		); err != nil {
			t.Fatal(err)
		}

		valid, err := svc.VerifyTrustedFile(
			modifiedPath,
			signaturePath,
			store,
		)

		if err != nil || valid {
			t.Fatal("modified document not rejected")
		}
	})

	t.Run("TrustRemoved", func(t *testing.T) {

		if err := store.Remove(id); err != nil {
			t.Fatal(err)
		}

		valid, err := svc.VerifyTrustedFile(
			documentPath,
			signaturePath,
			store,
		)

		if valid || !errors.Is(
			err, truststore.ErrUntrustedKey,
		) {
			t.Fatal("removed key is still trusted")
		}
	})
}
