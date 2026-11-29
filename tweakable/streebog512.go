package tweakable

import (
	"crypto/hmac"
	"encoding/binary"

	"github.com/deckhouse/gogost/v6/gost34112012512"
	"github.com/kasperdi/SPHINCSPLUS-golang/address"
)

// Streebog512Tweak — экспериментальная реализация
// криптографических примитивов SPHINCS+.
type Streebog512Tweak struct {
	N                   int
	MessageDigestLength int
}

// Проверка соответствия интерфейсу.
var _ TweakableHashFunction = (*Streebog512Tweak)(nil)

// Вычисление хеша последовательности данных.
func streebog512(parts ...[]byte) []byte {
	h := gost34112012512.New()

	for _, part := range parts {
		h.Write(part)
	}

	return h.Sum(nil)
}

// Псевдослучайная функция на основе HMAC.
func streebog512HMAC(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(gost34112012512.New, key)

	for _, part := range parts {
		mac.Write(part)
	}

	return mac.Sum(nil)
}

// MGF1 — расширение хеш-значения
// до необходимой длины.
func mgf1Streebog512(seed []byte, length int) []byte {
	result := make([]byte, 0, length)

	var counter uint32
	var counterBytes [4]byte

	for len(result) < length {
		binary.BigEndian.PutUint32(
			counterBytes[:], counter,
		)

		block := streebog512(
			seed,
			counterBytes[:],
		)

		result = append(result, block...)
		counter++
	}

	return result[:length]
}

// Hmsg — формирование дайджеста сообщения.
func (h *Streebog512Tweak) Hmsg(
	R, PKseed, PKroot, M []byte,
) []byte {
	digest := streebog512(
		[]byte{0x01},
		R,
		PKseed,
		PKroot,
		M,
	)

	seed := make([]byte, 0,
		len(R)+len(PKseed)+len(digest))

	seed = append(seed, R...)
	seed = append(seed, PKseed...)
	seed = append(seed, digest...)

	return mgf1Streebog512(
		seed,
		h.MessageDigestLength,
	)
}

// PRF — генерация секретных элементов.
func (h *Streebog512Tweak) PRF(
	SEED []byte,
	adrs *address.ADRS,
) []byte {
	return streebog512HMAC(
		SEED,
		[]byte{0x02},
		adrs.GetBytes(),
	)[:h.N]
}

// PRFmsg — генерация рандомизатора подписи.
func (h *Streebog512Tweak) PRFmsg(
	SKprf, OptRand, M []byte,
) []byte {
	return streebog512HMAC(
		SKprf,
		[]byte{0x03},
		OptRand,
		M,
	)[:h.N]
}

// F — хеширование с учётом адреса.
func (h *Streebog512Tweak) F(
	PKseed []byte,
	adrs *address.ADRS,
	tmp []byte,
) []byte {
	return streebog512(
		[]byte{0x04},
		PKseed,
		adrs.GetBytes(),
		tmp,
	)[:h.N]
}

// H — вычисление узлов дерева Меркла.
func (h *Streebog512Tweak) H(
	PKseed []byte,
	adrs *address.ADRS,
	tmp []byte,
) []byte {
	return h.F(PKseed, adrs, tmp)
}

// T_l — объединение криптографических значений.
func (h *Streebog512Tweak) T_l(
	PKseed []byte,
	adrs *address.ADRS,
	tmp []byte,
) []byte {
	return h.F(PKseed, adrs, tmp)
}
