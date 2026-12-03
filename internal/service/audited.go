package service

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/documents"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

// AuditedService объединяет прикладные операции
// и журналирование событий безопасности.
type AuditedService struct {
	mu      sync.Mutex
	service *Service
	journal *audit.Journal
	blocked bool
}

func OpenAudited(
	workers int,
	journalPath string,
) (*AuditedService, error) {

	svc, err := New(workers)
	if err != nil {
		return nil, err
	}

	journal, err := audit.Open(journalPath)
	if err != nil {
		return nil, err
	}

	return &AuditedService{
		service: svc,
		journal: journal,
	}, nil
}

// classifyResult преобразует результат операции
// в безопасную категорию события.
func classifyResult(
	valid bool,
	err error,
) (string, string) {

	if err == nil {

		if valid {
			return audit.ResultSuccess,
				audit.ReasonNone
		}

		return audit.ResultInvalid,
			audit.ReasonInvalidSig
	}

	switch {
	case errors.Is(err, keystore.ErrInvalidPassword), errors.Is(err, container.ErrLegacyAlgorithm):
		return audit.ResultError,
			audit.ReasonInvalidInput

	case errors.Is(err, keystore.ErrAuthentication):
		return audit.ResultDenied,
			audit.ReasonAuthentication

	case errors.Is(err, truststore.ErrUntrustedKey):
		return audit.ResultDenied,
			audit.ReasonUntrustedKey

	case errors.Is(err, truststore.ErrKeyIDMismatch):
		return audit.ResultDenied,
			audit.ReasonKeyIDMismatch

	case errors.Is(err, os.ErrNotExist),
		errors.Is(err, os.ErrExist),
		errors.Is(err, os.ErrPermission):

		return audit.ResultError,
			audit.ReasonIO

	case errors.Is(err, documents.ErrFileTooLarge):
		return audit.ResultError,
			audit.ReasonInvalidInput

	default:
		return audit.ResultError,
			audit.ReasonOther
	}
}

// execute выполняет операцию и регистрирует результат.
// Одновременно выполняется не более одной
// пользовательской операции.
func (s *AuditedService) execute(
	operation string,
	fn func() (bool, *container.KeyID, error),
) (bool, error) {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.blocked {
		return false, errors.New(
			"service is blocked or closed",
		)
	}

	if err := s.journal.CheckReady(); err != nil {
		s.blocked = true
		return false, fmt.Errorf("audit preflight failed; operation not started: %w", err)
	}
	start := time.Now()

	valid, id, operationErr := fn()

	duration := time.Since(start)

	result, reason := classifyResult(
		valid,
		operationErr,
	)

	logErr := s.journal.Append(
		operation,
		result,
		reason,
		id,
		duration,
	)

	if logErr != nil {

		s.blocked = true

		return false, fmt.Errorf(
			"audit append failed; operation may "+
				"already have completed "+
				"(operation error: %v): %w",
			operationErr,
			logErr,
		)
	}

	return valid, operationErr
}

func (s *AuditedService) GenerateKeys(
	basePath string,
	password string,
) (container.KeyID, error) {

	var id container.KeyID

	_, err := s.execute(
		audit.OpKeygen,
		func() (bool, *container.KeyID, error) {

			var err error

			id, err = s.service.GenerateKeys(
				basePath,
				password,
			)

			if err != nil {
				return false, nil, err
			}

			return true, &id, nil
		},
	)

	return id, err
}

func (s *AuditedService) SignFile(
	documentPath string,
	privateKeyPath string,
	signaturePath string,
	password string,
) error {

	_, err := s.execute(
		audit.OpSign,
		func() (bool, *container.KeyID, error) {

			id, err := s.service.signFile(
				documentPath,
				privateKeyPath,
				signaturePath,
				password,
			)

			return err == nil, id, err
		},
	)

	return err
}

func (s *AuditedService) VerifyFile(
	documentPath string,
	publicKeyPath string,
	signaturePath string,
) (bool, error) {

	return s.execute(
		audit.OpVerify,
		func() (bool, *container.KeyID, error) {

			valid, id, err := s.service.verifyFile(
				documentPath,
				publicKeyPath,
				signaturePath,
			)

			return valid, id, err
		},
	)
}

func (s *AuditedService) VerifyTrustedFile(
	documentPath string,
	signaturePath string,
	store *truststore.Store,
) (bool, error) {

	return s.execute(
		audit.OpVerifyTrusted,
		func() (bool, *container.KeyID, error) {

			valid, id, err := s.service.verifyTrustedFile(
				documentPath,
				signaturePath,
				store,
			)

			return valid, id, err
		},
	)
}

func (s *AuditedService) ImportTrustedKey(
	publicKeyPath string,
	expectedID container.KeyID,
	store *truststore.Store,
) error {

	_, err := s.execute(
		audit.OpTrustImport,
		func() (bool, *container.KeyID, error) {

			if store == nil {
				return false, &expectedID,
					errors.New("trust store is not initialized")
			}

			data, err := documents.ReadLimited(
				publicKeyPath,
				container.PublicKeyContainerSize,
			)

			if err != nil {
				return false, &expectedID, err
			}

			err = store.Import(data, expectedID)

			return err == nil, &expectedID, err
		},
	)

	return err
}

func (s *AuditedService) RemoveTrustedKey(
	id container.KeyID,
	store *truststore.Store,
) error {

	_, err := s.execute(
		audit.OpTrustRemove,
		func() (bool, *container.KeyID, error) {

			if store == nil {
				return false, &id,
					errors.New("trust store is not initialized")
			}

			err := store.Remove(id)

			return err == nil, &id, err
		},
	)

	return err
}

func (s *AuditedService) Close() error {

	s.mu.Lock()
	defer s.mu.Unlock()

	s.blocked = true

	return s.journal.Close()
}
