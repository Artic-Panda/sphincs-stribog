package service

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"
)

func TestServiceIntegration(t *testing.T) {

	dir := t.TempDir()

	svc, err := New(cryptoengine.DefaultWorkers)
	if err != nil {
		t.Fatal(err)
	}

	password := "Test-Password-2026!"

	basePath := filepath.Join(dir, "user")

	privatePath := basePath + ".spxkey"
	publicPath := basePath + ".spxpub"

	documentPath := filepath.Join(dir, "contract.txt")
	signaturePath := documentPath + ".spxsig"

	document := []byte("Electronic contract test")

	if err := os.WriteFile(
		documentPath, document, 0600,
	); err != nil {
		t.Fatal(err)
	}

	t.Run("GenerateKeys", func(t *testing.T) {

		_, err := svc.GenerateKeys(
			basePath,
			password,
		)
		if err != nil {
			t.Fatal(err)
		}

		privateInfo, err := os.Stat(privatePath)
		if err != nil {
			t.Fatal(err)
		}

		if privateInfo.Size() !=
			int64(keystore.PrivateKeyContainerSize) {

			t.Fatal("unexpected private key file size")
		}

		publicInfo, err := os.Stat(publicPath)
		if err != nil {
			t.Fatal(err)
		}

		if publicInfo.Size() !=
			int64(container.PublicKeyContainerSize) {

			t.Fatal("unexpected public key file size")
		}
	})

	t.Run("SignFile", func(t *testing.T) {

		err := svc.SignFile(
			documentPath,
			privatePath,
			signaturePath,
			password,
		)

		if err != nil {
			t.Fatal(err)
		}

		info, err := os.Stat(signaturePath)
		if err != nil {
			t.Fatal(err)
		}

		if info.Size() !=
			int64(container.SignatureContainerSize) {

			t.Fatal("unexpected signature size")
		}
	})

	t.Run("VerifyFile", func(t *testing.T) {

		valid, err := svc.VerifyFile(
			documentPath,
			publicPath,
			signaturePath,
		)

		if err != nil || !valid {
			t.Fatalf("verification failed: %v", err)
		}
	})

	t.Run("OriginalDocumentUnchanged", func(t *testing.T) {

		data, err := os.ReadFile(documentPath)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(data, document) {
			t.Fatal("original document was modified")
		}
	})

	t.Run("ModifiedDocument", func(t *testing.T) {

		modifiedPath := filepath.Join(
			dir, "modified.txt",
		)

		modified := bytes.Clone(document)
		modified[0] ^= 1

		if err := os.WriteFile(
			modifiedPath, modified, 0600,
		); err != nil {
			t.Fatal(err)
		}

		valid, err := svc.VerifyFile(
			modifiedPath,
			publicPath,
			signaturePath,
		)

		if err != nil || valid {
			t.Fatal("modified document not rejected")
		}
	})

	t.Run("WrongPassword", func(t *testing.T) {

		output := filepath.Join(dir, "wrong.spxsig")

		err := svc.SignFile(
			documentPath,
			privatePath,
			output,
			"Incorrect-Password!",
		)

		if !errors.Is(
			err, keystore.ErrAuthentication,
		) {
			t.Fatal("wrong password not rejected")
		}

		if _, err := os.Stat(output); !errors.Is(
			err, os.ErrNotExist,
		) {
			t.Fatal("signature created with wrong password")
		}
	})

	t.Run("ModifiedSignature", func(t *testing.T) {

		data, err := os.ReadFile(signaturePath)
		if err != nil {
			t.Fatal(err)
		}

		data[len(data)/2] ^= 1

		modifiedPath := filepath.Join(
			dir, "modified.spxsig",
		)

		if err := os.WriteFile(
			modifiedPath, data, 0600,
		); err != nil {
			t.Fatal(err)
		}

		valid, err := svc.VerifyFile(
			documentPath,
			publicPath,
			modifiedPath,
		)

		if err != nil || valid {
			t.Fatal("modified signature not rejected")
		}
	})

	t.Run("PreventSignatureOverwrite", func(t *testing.T) {

		before, err := os.ReadFile(signaturePath)
		if err != nil {
			t.Fatal(err)
		}

		err = svc.SignFile(
			documentPath,
			privatePath,
			signaturePath,
			password,
		)

		if !errors.Is(err, os.ErrExist) {
			t.Fatal("signature overwrite was not rejected")
		}

		after, err := os.ReadFile(signaturePath)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(before, after) {
			t.Fatal("existing signature was modified")
		}
	})
}
