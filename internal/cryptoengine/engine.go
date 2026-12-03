package cryptoengine

import (
	"errors"
	"fmt"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
	"github.com/kasperdi/SPHINCSPLUS-golang/sphincs"
)

const (
	AlgorithmID = "SPX-STREEBOG512-N64-K40-A9-SIMPLE-V2"

	PublicKeySize  = 128
	PrivateKeySize = 256
	SignatureSize  = 172544

	DefaultWorkers = 8
	MaxWorkers     = 24

	MaxMessageSize = 32 * 1024 * 1024
)

// Engine предоставляет интерфейс
// криптографических операций.
type Engine struct {
	params *parameters.Parameters
}

// KeyPair представляет ключевую пару.
type KeyPair struct {
	PrivateKey []byte
	PublicKey  []byte
}

// New создает экземпляр криптографического модуля.
func New(workers int) (*Engine, error) {

	if workers < 1 || workers > MaxWorkers {
		return nil, fmt.Errorf(
			"workers must be between 1 and %d",
			MaxWorkers,
		)
	}

	params :=
		parameters.MakeSphincsPlusStreebog512fParallelFORS40(
			true,
			workers,
			workers,
		)

	return &Engine{
		params: params,
	}, nil
}

// GenerateKeyPair формирует новую ключевую пару.
func (e *Engine) GenerateKeyPair() (*KeyPair, error) {

	sk, pk := sphincs.Spx_keygen(e.params)

	privateKey, err := sk.SerializeSK()
	if err != nil {
		return nil, err
	}

	publicKey, err := pk.SerializePK()
	if err != nil {
		return nil, err
	}

	if len(privateKey) != PrivateKeySize ||
		len(publicKey) != PublicKeySize {
		return nil, errors.New("unexpected key size")
	}

	return &KeyPair{
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, nil
}

// Sign формирует электронную подпись сообщения.
func (e *Engine) Sign(
	message []byte,
	privateKey []byte,
) ([]byte, error) {

	if len(message) > MaxMessageSize {
		return nil, errors.New("message is too large")
	}

	if len(privateKey) != PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}

	sk, err := sphincs.DeserializeSK(
		e.params,
		privateKey,
	)

	if err != nil {
		return nil, err
	}

	signature := sphincs.Spx_sign(
		e.params,
		message,
		sk,
	)

	// Дополнительная проверка сформированной
	// подписи по открытой части закрытого ключа.
	pk := &sphincs.SPHINCS_PK{
		PKseed: sk.PKseed,
		PKroot: sk.PKroot,
	}

	if !sphincs.Spx_verify(
		e.params,
		message,
		signature,
		pk,
	) {
		return nil, errors.New(
			"generated signature verification failed",
		)
	}

	data, err := signature.SerializeSignature()
	if err != nil {
		return nil, err
	}

	if len(data) != SignatureSize {
		return nil, errors.New("unexpected signature size")
	}

	return data, nil
}

// Verify проверяет электронную подпись.
func (e *Engine) Verify(
	message []byte,
	signature []byte,
	publicKey []byte,
) (bool, error) {

	if len(message) > MaxMessageSize {
		return false, errors.New("message is too large")
	}

	if len(publicKey) != PublicKeySize {
		return false, errors.New("invalid public key size")
	}

	if len(signature) != SignatureSize {
		return false, errors.New("invalid signature size")
	}

	pk, err := sphincs.DeserializePK(
		e.params,
		publicKey,
	)

	if err != nil {
		return false, err
	}

	sig, err := sphincs.DeserializeSignature(
		e.params,
		signature,
	)

	if err != nil {
		return false, err
	}

	return sphincs.Spx_verify(
		e.params,
		message,
		sig,
		pk,
	), nil
}
