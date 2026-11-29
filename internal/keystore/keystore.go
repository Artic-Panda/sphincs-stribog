package keystore

import (
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"encoding/binary"
	"errors"

	"github.com/deckhouse/gogost/v6/gost34112012512"
	"github.com/deckhouse/gogost/v6/gost3412128"
	"github.com/deckhouse/gogost/v6/mgm"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

const (
	Iterations = 100_000

	SaltSize          = 32
	NonceSize         = 16
	TagSize           = 16
	EncryptionKeySize = 32

	MinPasswordSize = 12
	MaxPasswordSize = 1024

	iterationsOffset = container.HeaderSize
	saltOffset       = iterationsOffset + 4
	nonceOffset      = saltOffset + SaltSize
	ciphertextOffset = nonceOffset + NonceSize

	PayloadSize = 4 + SaltSize + NonceSize +
		cryptoengine.PrivateKeySize + TagSize

	PrivateKeyContainerSize = container.HeaderSize +
		PayloadSize
)

var (
	ErrAuthentication = errors.New(
		"incorrect password or damaged private key",
	)
)

// validatePassword проверяет допустимость пароля.
// Размер измеряется в байтах UTF-8.
func validatePassword(password string) error {
	if len(password) < MinPasswordSize {
		return errors.New("password is too short")
	}

	if len(password) > MaxPasswordSize {
		return errors.New("password is too long")
	}

	return nil
}

// deriveKey вырабатывает 256-битный ключ шифрования.
func deriveKey(
	password string,
	salt []byte,
) ([]byte, error) {

	return pbkdf2.Key(
		gost34112012512.New,
		password,
		salt,
		Iterations,
		EncryptionKeySize,
	)
}

// newAEAD создаёт экземпляр Кузнечик-MGM.
func newAEAD(key []byte) (cipher.AEAD, error) {

	if len(key) != EncryptionKeySize {
		return nil, errors.New("invalid encryption key size")
	}

	block := gost3412128.NewCipher(key)

	return mgm.NewMGM(block, TagSize)
}

// PublicKeyFromPrivate извлекает открытую часть
// сериализованного закрытого ключа.
func PublicKeyFromPrivate(
	privateKey []byte,
) ([]byte, error) {

	if len(privateKey) != cryptoengine.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}

	offset := cryptoengine.PrivateKeySize -
		cryptoengine.PublicKeySize

	publicKey := make(
		[]byte,
		cryptoengine.PublicKeySize,
	)

	copy(publicKey, privateKey[offset:])

	return publicKey, nil
}

// Encrypt создаёт защищённый контейнер закрытого ключа.
func Encrypt(
	privateKey []byte,
	password string,
) ([]byte, error) {

	if err := validatePassword(password); err != nil {
		return nil, err
	}

	publicKey, err := PublicKeyFromPrivate(privateKey)
	if err != nil {
		return nil, err
	}

	id, err := container.KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	// Заголовок и параметры парольной защиты.
	header := make([]byte, ciphertextOffset)

	copy(header[0:4], container.Magic)

	header[4] = container.Version
	header[5] = container.TypePrivateKey

	binary.BigEndian.PutUint16(
		header[6:8],
		container.AlgorithmCode,
	)

	copy(header[8:40], id[:])

	binary.BigEndian.PutUint32(
		header[40:44],
		uint32(PayloadSize),
	)

	binary.BigEndian.PutUint32(
		header[iterationsOffset:saltOffset],
		Iterations,
	)

	salt := header[saltOffset:nonceOffset]
	nonce := header[nonceOffset:ciphertextOffset]

	// Независимые случайные соль и синхропосылка.
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	// Требование режима MGM:
	// старший бит синхропосылки равен нулю.
	nonce[0] &= 0x7F

	key, err := deriveKey(password, salt)
	if err != nil {
		return nil, err
	}

	defer clear(key)

	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}

	// Заголовок включается в AAD.
	ciphertext := aead.Seal(
		nil,
		nonce,
		privateKey,
		header,
	)

	result := make([]byte, PrivateKeyContainerSize)

	copy(result[:ciphertextOffset], header)
	copy(result[ciphertextOffset:], ciphertext)

	return result, nil
}

// Decrypt расшифровывает защищённый закрытый ключ.
func Decrypt(
	data []byte,
	password string,
) ([]byte, error) {

	if err := validatePassword(password); err != nil {
		return nil, err
	}

	// Проверки выполняются до затратной операции PBKDF2.
	if len(data) != PrivateKeyContainerSize {
		return nil, errors.New("invalid container size")
	}

	if string(data[0:4]) != container.Magic {
		return nil, errors.New("invalid magic")
	}

	if data[4] != container.Version {
		return nil, errors.New("unsupported version")
	}

	if data[5] != container.TypePrivateKey {
		return nil, errors.New("unexpected container type")
	}

	if binary.BigEndian.Uint16(data[6:8]) !=
		container.AlgorithmCode {

		return nil, errors.New("unsupported algorithm")
	}

	if binary.BigEndian.Uint32(data[40:44]) !=
		uint32(PayloadSize) {

		return nil, errors.New("invalid payload size")
	}

	iterations := binary.BigEndian.Uint32(
		data[iterationsOffset:saltOffset],
	)

	if iterations != Iterations {
		return nil, errors.New(
			"unsupported iteration count",
		)
	}

	salt := data[saltOffset:nonceOffset]
	nonce := data[nonceOffset:ciphertextOffset]

	if nonce[0]&0x80 != 0 {
		return nil, errors.New("invalid MGM nonce")
	}

	key, err := deriveKey(password, salt)
	if err != nil {
		return nil, err
	}

	defer clear(key)

	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}

	// Проверка имитовставки и расшифрование.
	privateKey, err := aead.Open(
		nil,
		nonce,
		data[ciphertextOffset:],
		data[:ciphertextOffset],
	)

	if err != nil {
		return nil, ErrAuthentication
	}

	publicKey, err := PublicKeyFromPrivate(privateKey)
	if err != nil {
		clear(privateKey)
		return nil, err
	}

	expectedID, err := container.KeyIDFor(publicKey)
	if err != nil {
		clear(privateKey)
		return nil, err
	}

	var storedID container.KeyID

	copy(storedID[:], data[8:40])

	// Проверяем соответствие ключа идентификатору.
	if storedID != expectedID {
		clear(privateKey)
		return nil, ErrAuthentication
	}

	return privateKey, nil
}
