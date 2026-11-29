package truststore

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/documents"
)

var (
	ErrUntrustedKey  = errors.New("public key is not trusted")
	ErrKeyIDMismatch = errors.New("public key ID mismatch")
)

type Store struct {
	dir string
}

// New открывает локальное хранилище доверенных ключей.
func New(dir string) (*Store, error) {

	if dir == "" {
		return nil, errors.New("empty trust store path")
	}

	absolutePath, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(absolutePath, 0700); err != nil {
		return nil, err
	}

	return &Store{
		dir: absolutePath,
	}, nil
}

// ParseKeyID преобразует строку в идентификатор ключа.
func ParseKeyID(value string) (container.KeyID, error) {

	var id container.KeyID

	if len(value) != container.KeyIDSize*2 {
		return id, errors.New("invalid key ID length")
	}

	data, err := hex.DecodeString(value)
	if err != nil {
		return id, err
	}

	copy(id[:], data)

	return id, nil
}

// keyPath формирует путь исключительно из Key ID.
func (s *Store) keyPath(id container.KeyID) string {

	name := hex.EncodeToString(id[:]) + ".spxpub"

	return filepath.Join(s.dir, name)
}

// Import добавляет открытый ключ после проверки
// ожидаемого идентификатора.
func (s *Store) Import(
	publicData []byte,
	expectedID container.KeyID,
) error {

	publicKey, err := container.DecodePublicKey(publicData)
	if err != nil {
		return err
	}

	actualID, err := container.KeyIDFor(publicKey)
	if err != nil {
		return err
	}

	if actualID != expectedID {
		return ErrKeyIDMismatch
	}

	// Повторно формируем корректный контейнер.
	data, err := container.EncodePublicKey(publicKey)
	if err != nil {
		return err
	}

	return documents.WriteNew(
		s.keyPath(actualID),
		data,
	)
}

// Lookup возвращает доверенный открытый ключ.
func (s *Store) Lookup(
	id container.KeyID,
) ([]byte, error) {

	data, err := documents.ReadLimited(
		s.keyPath(id),
		container.PublicKeyContainerSize,
	)

	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrUntrustedKey
	}

	if err != nil {
		return nil, err
	}

	publicKey, err := container.DecodePublicKey(data)
	if err != nil {
		return nil, err
	}

	actualID, err := container.KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	if actualID != id {
		return nil, ErrKeyIDMismatch
	}

	return publicKey, nil
}

// Remove исключает открытый ключ из локального
// списка доверенных ключей.
func (s *Store) Remove(id container.KeyID) error {

	err := os.Remove(s.keyPath(id))

	if errors.Is(err, os.ErrNotExist) {
		return ErrUntrustedKey
	}

	return err
}
