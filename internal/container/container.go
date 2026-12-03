package container

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/deckhouse/gogost/v6/gost34112012256"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
)

const (
	Magic   = "SPXC"
	Version = 1

	TypePublicKey  = 1
	TypeSignature  = 2
	TypePrivateKey = 3

	AlgorithmCode uint16 = 2 // V6; code 1 is reserved for V4

	KeyIDSize  = 32
	HeaderSize = 44

	PublicKeyContainerSize = HeaderSize +
		cryptoengine.PublicKeySize

	SignatureContainerSize = HeaderSize +
		cryptoengine.SignatureSize

	keyIDDomain   = "SPX-KEY-ID-V1\x00"
	signingDomain = "SPX-DOC-SIG-V1\x00"

	MaxDocumentSize = cryptoengine.MaxMessageSize -
		HeaderSize - len(signingDomain)
)

// ErrLegacyAlgorithm indicates a container from the V4 release.
var ErrLegacyAlgorithm = errors.New("контейнер V4 несовместим с V6; используйте релиз V4 для старых ключей и подписей")

// ValidateAlgorithm rejects legacy and unknown algorithm codes before use.
func ValidateAlgorithm(code uint16) error {
	switch code {
	case AlgorithmCode:
		return nil
	case 1:
		return ErrLegacyAlgorithm
	default:
		return errors.New("unsupported algorithm")
	}
}

// KeyID представляет идентификатор ключевой пары.
type KeyID [KeyIDSize]byte

// KeyIDFor вычисляет идентификатор открытого ключа.
func KeyIDFor(publicKey []byte) (KeyID, error) {

	var id KeyID

	if len(publicKey) != cryptoengine.PublicKeySize {
		return id, errors.New("invalid public key size")
	}

	var algorithm [2]byte
	binary.BigEndian.PutUint16(
		algorithm[:],
		AlgorithmCode,
	)

	h := gost34112012256.New()

	h.Write([]byte(keyIDDomain))
	h.Write(algorithm[:])
	h.Write(publicKey)

	copy(id[:], h.Sum(nil))

	return id, nil
}

// makeHeader формирует заголовок контейнера.
func makeHeader(
	kind byte,
	id KeyID,
	payloadSize int,
) [HeaderSize]byte {

	var header [HeaderSize]byte

	copy(header[0:4], Magic)

	header[4] = Version
	header[5] = kind

	binary.BigEndian.PutUint16(
		header[6:8],
		AlgorithmCode,
	)

	copy(header[8:40], id[:])

	binary.BigEndian.PutUint32(
		header[40:44],
		uint32(payloadSize),
	)

	return header
}

// encode формирует бинарный контейнер.
func encode(
	kind byte,
	id KeyID,
	payload []byte,
) []byte {

	header := makeHeader(
		kind,
		id,
		len(payload),
	)

	data := make(
		[]byte,
		HeaderSize+len(payload),
	)

	copy(data[:HeaderSize], header[:])
	copy(data[HeaderSize:], payload)

	return data
}

// decode проверяет заголовок и извлекает данные.
func decode(
	data []byte,
	expectedType byte,
	expectedSize int,
) ([]byte, KeyID, error) {

	var id KeyID

	if len(data) < HeaderSize {
		return nil, id, errors.New(
			"container header is truncated",
		)
	}

	if string(data[0:4]) != Magic {
		return nil, id, errors.New("invalid magic")
	}

	if data[4] != Version {
		return nil, id, errors.New(
			"unsupported container version",
		)
	}

	if data[5] != expectedType {
		return nil, id, errors.New(
			"unexpected container type",
		)
	}

	algorithm := binary.BigEndian.Uint16(
		data[6:8],
	)

	if err := ValidateAlgorithm(algorithm); err != nil {
		return nil, id, err
	}

	payloadSize := binary.BigEndian.Uint32(
		data[40:44],
	)

	if payloadSize != uint32(expectedSize) {
		return nil, id, errors.New(
			"invalid payload length",
		)
	}

	if len(data) != HeaderSize+expectedSize {
		return nil, id, errors.New(
			"invalid container size",
		)
	}

	copy(id[:], data[8:40])

	payload := bytes.Clone(data[HeaderSize:])

	return payload, id, nil
}

// EncodePublicKey формирует контейнер открытого ключа.
func EncodePublicKey(publicKey []byte) ([]byte, error) {

	id, err := KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	return encode(
		TypePublicKey,
		id,
		publicKey,
	), nil
}

// DecodePublicKey извлекает открытый ключ.
func DecodePublicKey(data []byte) ([]byte, error) {

	publicKey, id, err := decode(
		data,
		TypePublicKey,
		cryptoengine.PublicKeySize,
	)

	if err != nil {
		return nil, err
	}

	expectedID, err := KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	if id != expectedID {
		return nil, errors.New("public key ID mismatch")
	}

	return publicKey, nil
}

// EncodeSignature формирует контейнер подписи.
func EncodeSignature(
	signature []byte,
	publicKey []byte,
) ([]byte, error) {

	if len(signature) != cryptoengine.SignatureSize {
		return nil, errors.New("invalid signature size")
	}

	id, err := KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	return encode(
		TypeSignature,
		id,
		signature,
	), nil
}

// DecodeSignature извлекает подпись и заявленный KeyID.
// Подлинность этих данных устанавливается при верификации.
func DecodeSignature(data []byte) ([]byte, KeyID, error) {

	return decode(
		data,
		TypeSignature,
		cryptoengine.SignatureSize,
	)
}

// SigningMessage формирует данные для подписания,
// связывая документ с заголовком контейнера.
func SigningMessage(
	document []byte,
	publicKey []byte,
) ([]byte, error) {

	if len(document) > MaxDocumentSize {
		return nil, errors.New("document is too large")
	}

	id, err := KeyIDFor(publicKey)
	if err != nil {
		return nil, err
	}

	header := makeHeader(
		TypeSignature,
		id,
		cryptoengine.SignatureSize,
	)

	message := make(
		[]byte,
		0,
		len(signingDomain)+HeaderSize+len(document),
	)

	message = append(message, signingDomain...)
	message = append(message, header[:]...)
	message = append(message, document...)

	return message, nil
}
