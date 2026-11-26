package tweakable

import (
	"crypto/hmac"
	"encoding/binary"

	"github.com/deckhouse/gogost/v6/gost34112012512"
	"github.com/kasperdi/SPHINCSPLUS-golang/address"
)

// Streebog512Tweak вЂ” СЌРєСЃРїРµСЂРёРјРµРЅС‚Р°Р»СЊРЅР°СЏ СЂРµР°Р»РёР·Р°С†РёСЏ
// РєСЂРёРїС‚РѕРіСЂР°С„РёС‡РµСЃРєРёС… РїСЂРёРјРёС‚РёРІРѕРІ SPHINCS+.
type Streebog512Tweak struct {
	N                   int
	MessageDigestLength int
}

// РџСЂРѕРІРµСЂРєР° СЃРѕРѕС‚РІРµС‚СЃС‚РІРёСЏ РёРЅС‚РµСЂС„РµР№СЃСѓ.
var _ TweakableHashFunction = (*Streebog512Tweak)(nil)

// Р’С‹С‡РёСЃР»РµРЅРёРµ С…РµС€Р° РїРѕСЃР»РµРґРѕРІР°С‚РµР»СЊРЅРѕСЃС‚Рё РґР°РЅРЅС‹С….
func streebog512(parts ...[]byte) []byte {
	h := gost34112012512.New()

	for _, part := range parts {
		h.Write(part)
	}

	return h.Sum(nil)
}

// РџСЃРµРІРґРѕСЃР»СѓС‡Р°Р№РЅР°СЏ С„СѓРЅРєС†РёСЏ РЅР° РѕСЃРЅРѕРІРµ HMAC.
func streebog512HMAC(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(gost34112012512.New, key)

	for _, part := range parts {
		mac.Write(part)
	}

	return mac.Sum(nil)
}

// MGF1 вЂ” СЂР°СЃС€РёСЂРµРЅРёРµ С…РµС€-Р·РЅР°С‡РµРЅРёСЏ
// РґРѕ РЅРµРѕР±С…РѕРґРёРјРѕР№ РґР»РёРЅС‹.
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

// Hmsg вЂ” С„РѕСЂРјРёСЂРѕРІР°РЅРёРµ РґР°Р№РґР¶РµСЃС‚Р° СЃРѕРѕР±С‰РµРЅРёСЏ.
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

// PRF вЂ” РіРµРЅРµСЂР°С†РёСЏ СЃРµРєСЂРµС‚РЅС‹С… СЌР»РµРјРµРЅС‚РѕРІ.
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

// PRFmsg вЂ” РіРµРЅРµСЂР°С†РёСЏ СЂР°РЅРґРѕРјРёР·Р°С‚РѕСЂР° РїРѕРґРїРёСЃРё.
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

// F вЂ” С…РµС€РёСЂРѕРІР°РЅРёРµ СЃ СѓС‡С‘С‚РѕРј Р°РґСЂРµСЃР°.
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

// H вЂ” РІС‹С‡РёСЃР»РµРЅРёРµ СѓР·Р»РѕРІ РґРµСЂРµРІР° РњРµСЂРєР»Р°.
func (h *Streebog512Tweak) H(
	PKseed []byte,
	adrs *address.ADRS,
	tmp []byte,
) []byte {
	return h.F(PKseed, adrs, tmp)
}

// T_l вЂ” РѕР±СЉРµРґРёРЅРµРЅРёРµ РєСЂРёРїС‚РѕРіСЂР°С„РёС‡РµСЃРєРёС… Р·РЅР°С‡РµРЅРёР№.
func (h *Streebog512Tweak) T_l(
	PKseed []byte,
	adrs *address.ADRS,
	tmp []byte,
) []byte {
	return h.F(PKseed, adrs, tmp)
}
