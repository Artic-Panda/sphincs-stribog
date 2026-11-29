package service

import (
	"errors"
	"fmt"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/documents"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

type Service struct {
	engine *cryptoengine.Engine
}

// New создаёт прикладной сервис.
func New(workers int) (*Service, error) {

	engine, err := cryptoengine.New(workers)
	if err != nil {
		return nil, err
	}

	return &Service{
		engine: engine,
	}, nil
}

// GenerateKeys создаёт и сохраняет ключевую пару.
//
// basePath — путь без расширения.
func (s *Service) GenerateKeys(
	basePath string,
	password string,
) (container.KeyID, error) {

	var emptyID container.KeyID

	if basePath == "" {
		return emptyID, errors.New("empty key path")
	}

	keys, err := s.engine.GenerateKeyPair()
	if err != nil {
		return emptyID, err
	}

	defer clear(keys.PrivateKey)

	id, err := container.KeyIDFor(keys.PublicKey)
	if err != nil {
		return emptyID, err
	}

	publicData, err := container.EncodePublicKey(
		keys.PublicKey,
	)
	if err != nil {
		return emptyID, err
	}

	privateData, err := keystore.Encrypt(
		keys.PrivateKey,
		password,
	)
	if err != nil {
		return emptyID, err
	}

	publicPath := basePath + ".spxpub"
	privatePath := basePath + ".spxkey"

	// Сначала сохраняем открытый ключ.
	if err := documents.WriteNew(
		publicPath,
		publicData,
	); err != nil {

		return emptyID, fmt.Errorf(
			"save public key: %w", err,
		)
	}

	// Закрытый ключ сохраняется только
	// в зашифрованном виде.
	if err := documents.WriteNew(
		privatePath,
		privateData,
	); err != nil {

		return emptyID, fmt.Errorf(
			"public key was saved, but private key "+
				"could not be saved: %w", err,
		)
	}

	return id, nil
}

// SignFile формирует отсоединённую подпись документа.
func (s *Service) SignFile(
	documentPath string,
	privateKeyPath string,
	signaturePath string,
	password string,
) error {

	document, err := documents.ReadLimited(
		documentPath,
		container.MaxDocumentSize,
	)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}

	encryptedKey, err := documents.ReadLimited(
		privateKeyPath,
		keystore.PrivateKeyContainerSize,
	)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}

	privateKey, err := keystore.Decrypt(
		encryptedKey,
		password,
	)
	if err != nil {
		return fmt.Errorf("decrypt private key: %w", err)
	}

	defer clear(privateKey)

	publicKey, err := keystore.PublicKeyFromPrivate(
		privateKey,
	)
	if err != nil {
		return err
	}

	message, err := container.SigningMessage(
		document,
		publicKey,
	)
	if err != nil {
		return err
	}

	signature, err := s.engine.Sign(
		message,
		privateKey,
	)
	if err != nil {
		return fmt.Errorf("sign document: %w", err)
	}

	signatureData, err := container.EncodeSignature(
		signature,
		publicKey,
	)
	if err != nil {
		return err
	}

	if err := documents.WriteNew(
		signaturePath,
		signatureData,
	); err != nil {

		return fmt.Errorf("save signature: %w", err)
	}

	return nil
}

// VerifyFile проверяет отсоединённую подпись.
// Доверие к открытому ключу устанавливается
// вызывающей стороной.
func (s *Service) VerifyFile(
	documentPath string,
	publicKeyPath string,
	signaturePath string,
) (bool, error) {

	document, err := documents.ReadLimited(
		documentPath,
		container.MaxDocumentSize,
	)
	if err != nil {
		return false, fmt.Errorf(
			"read document: %w", err,
		)
	}

	publicData, err := documents.ReadLimited(
		publicKeyPath,
		container.PublicKeyContainerSize,
	)
	if err != nil {
		return false, fmt.Errorf(
			"read public key: %w", err,
		)
	}

	publicKey, err := container.DecodePublicKey(
		publicData,
	)
	if err != nil {
		return false, err
	}

	signatureData, err := documents.ReadLimited(
		signaturePath,
		container.SignatureContainerSize,
	)
	if err != nil {
		return false, fmt.Errorf(
			"read signature: %w", err,
		)
	}

	signature, signatureID, err :=
		container.DecodeSignature(signatureData)

	if err != nil {
		return false, err
	}

	expectedID, err := container.KeyIDFor(publicKey)
	if err != nil {
		return false, err
	}

	if signatureID != expectedID {
		return false, nil
	}

	message, err := container.SigningMessage(
		document,
		publicKey,
	)
	if err != nil {
		return false, err
	}

	return s.engine.Verify(
		message,
		signature,
		publicKey,
	)
}

func (s *Service) VerifyTrustedFile(
	documentPath string,
	signaturePath string,
	store *truststore.Store,
) (bool, error) {

	if store == nil {
		return false, errors.New("trust store is not initialized")
	}

	signatureData, err := documents.ReadLimited(
		signaturePath,
		container.SignatureContainerSize,
	)
	if err != nil {
		return false, fmt.Errorf("read signature: %w", err)
	}

	signature, id, err :=
		container.DecodeSignature(signatureData)

	if err != nil {
		return false, err
	}

	// Поиск открытого ключа в доверенном хранилище.
	publicKey, err := store.Lookup(id)
	if err != nil {
		return false, fmt.Errorf("find trusted key: %w", err)
	}

	document, err := documents.ReadLimited(
		documentPath,
		container.MaxDocumentSize,
	)
	if err != nil {
		return false, fmt.Errorf("read document: %w", err)
	}

	message, err := container.SigningMessage(
		document,
		publicKey,
	)
	if err != nil {
		return false, err
	}

	return s.engine.Verify(
		message,
		signature,
		publicKey,
	)
}
