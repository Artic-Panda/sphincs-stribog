package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

func TestAuditedService(t *testing.T) {

	dir := t.TempDir()

	journalPath := filepath.Join(dir, "audit.jsonl")

	svc, err := OpenAudited(
		cryptoengine.DefaultWorkers,
		journalPath,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer svc.Close()

	store, err := truststore.New(
		filepath.Join(dir, "trusted"),
	)
	if err != nil {
		t.Fatal(err)
	}

	password := "Test-Password-2026!"

	basePath := filepath.Join(dir, "user")
	documentPath := filepath.Join(dir, "contract.txt")
	signaturePath := documentPath + ".spxsig"

	if err := os.WriteFile(
		documentPath,
		[]byte("Test document"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	// Событие 1. Генерация ключей.
	id, err := svc.GenerateKeys(basePath, password)
	if err != nil {
		t.Fatal(err)
	}

	// Событие 2. Подписание.
	err = svc.SignFile(
		documentPath,
		basePath+".spxkey",
		signaturePath,
		password,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Событие 3. Обычная проверка.
	valid, err := svc.VerifyFile(
		documentPath,
		basePath+".spxpub",
		signaturePath,
	)

	if err != nil || !valid {
		t.Fatal("verification failed", err)
	}

	// Событие 4. Неизвестный подписант.
	valid, err = svc.VerifyTrustedFile(
		documentPath,
		signaturePath,
		store,
	)

	if valid || !errors.Is(
		err, truststore.ErrUntrustedKey,
	) {
		t.Fatal("untrusted signer accepted")
	}

	// Событие 5. Импорт доверенного ключа.
	err = svc.ImportTrustedKey(
		basePath+".spxpub",
		id,
		store,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Событие 6. Доверенная проверка.
	valid, err = svc.VerifyTrustedFile(
		documentPath,
		signaturePath,
		store,
	)

	if err != nil || !valid {
		t.Fatal("trusted verification failed", err)
	}

	// Событие 7. Неверный пароль.
	err = svc.SignFile(
		documentPath,
		basePath+".spxkey",
		filepath.Join(dir, "wrong.spxsig"),
		"Incorrect-Password!",
	)

	if !errors.Is(err, keystore.ErrAuthentication) {
		t.Fatal("incorrect password accepted")
	}

	// Событие 8. Изменение документа.
	if err := os.WriteFile(
		documentPath,
		[]byte("Modified document"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	valid, err = svc.VerifyTrustedFile(
		documentPath,
		signaturePath,
		store,
	)

	if err != nil || valid {
		t.Fatal("modified document accepted")
	}

	// Событие 9. Исключение доверенного ключа.
	if err := svc.RemoveTrustedKey(id, store); err != nil {
		t.Fatal(err)
	}

	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}

	entries, err := audit.ReadAll(journalPath)
	if err != nil {
		t.Fatal(err)
	}

	expected := []struct {
		operation string
		result    string
		reason    string
	}{
		{audit.OpKeygen, audit.ResultSuccess, audit.ReasonNone},
		{audit.OpSign, audit.ResultSuccess, audit.ReasonNone},
		{audit.OpVerify, audit.ResultSuccess, audit.ReasonNone},
		{audit.OpVerifyTrusted, audit.ResultDenied, audit.ReasonUntrustedKey},
		{audit.OpTrustImport, audit.ResultSuccess, audit.ReasonNone},
		{audit.OpVerifyTrusted, audit.ResultSuccess, audit.ReasonNone},
		{audit.OpSign, audit.ResultDenied, audit.ReasonAuthentication},
		{audit.OpVerifyTrusted, audit.ResultInvalid, audit.ReasonInvalidSig},
		{audit.OpTrustRemove, audit.ResultSuccess, audit.ReasonNone},
	}

	if len(entries) != len(expected) {
		t.Fatalf(
			"expected %d events, got %d",
			len(expected), len(entries),
		)
	}

	for i, want := range expected {

		got := entries[i]

		if got.Operation != want.operation ||
			got.Result != want.result ||
			got.Reason != want.reason {

			t.Fatalf(
				"unexpected event at position %d: %+v",
				i+1, got,
			)
		}
	}
}

func TestAuditFailure(t *testing.T) {

	dir := t.TempDir()

	svc, err := OpenAudited(
		cryptoengine.DefaultWorkers,
		filepath.Join(dir, "audit.jsonl"),
	)

	if err != nil {
		t.Fatal(err)
	}

	defer svc.Close()

	// Имитация отказа журнала.
	if err := svc.journal.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = svc.VerifyFile(
		"missing-document",
		"missing-key",
		"missing-signature",
	)

	if err == nil {
		t.Fatal("journal failure was ignored")
	}

	if !svc.blocked {
		t.Fatal("service was not blocked")
	}

	basePath := filepath.Join(dir, "user")

	_, err = svc.GenerateKeys(
		basePath,
		"Test-Password-2026!",
	)

	if err == nil {
		t.Fatal("blocked service performed operation")
	}

	if _, err := os.Stat(
		basePath + ".spxkey",
	); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("blocked service created a key")
	}
}
