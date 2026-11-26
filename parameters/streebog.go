package parameters

import (
	"github.com/kasperdi/SPHINCSPLUS-golang/tweakable"
)

func MakeSphincsPlusStreebog256fSimple(
	randomize bool,
) *Parameters {

	// Сохраняем параметры исходного алгоритма.
	params := MakeSphincsPlusSHAKE256256fSimple(
		randomize,
	)

	// Определяем длину результата Hmsg.
	mdLen := (params.K*params.A + 7) / 8

	treeLen := (params.H -
		params.H/params.D + 7) / 8

	leafLen := (params.H/params.D + 7) / 8

	m := mdLen + treeLen + leafLen

	// Подключаем собственную реализацию.
	params.Tweak = &tweakable.Streebog256Tweak{
		N:                   params.N,
		MessageDigestLength: m,
	}

	return params
}
