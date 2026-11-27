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

func MakeSphincsPlusStreebog512fSimple(
	randomize bool,
) *Parameters {

	// n = 64 байта (512 бит).
	// Остальные параметры сохраняются.
	params := MakeSphincsPlus(
		64, // n
		16, // w
		68, // h
		17, // d
		35, // k
		9,  // a
		"SHAKE256-simple",
		randomize,
	)

	// Расчет длины дайджеста сообщения.
	mdLen := (params.K*params.A + 7) / 8

	treeLen := (params.H -
		params.H/params.D + 7) / 8

	leafLen := (params.H/params.D + 7) / 8

	m := mdLen + treeLen + leafLen

	// Замена исходной хеширующей конструкции.
	params.Tweak = &tweakable.Streebog512Tweak{
		N:                   params.N,
		MessageDigestLength: m,
	}

	return params
}

func MakeSphincsPlusStreebog512fParallel(
	randomize bool,
	workers int,
) *Parameters {

	params := MakeSphincsPlusStreebog512fSimple(
		randomize,
	)

	if workers < 1 {
		workers = 1
	}

	params.Workers = workers

	return params
}

func MakeSphincsPlusStreebog512fParallelFORS(
	randomize bool,
	wotsWorkers int,
	forsWorkers int,
) *Parameters {

	params := MakeSphincsPlusStreebog512fParallel(
		randomize,
		wotsWorkers,
	)

	if forsWorkers < 1 {
		forsWorkers = 1
	}

	params.FORSWorkers = forsWorkers

	return params
}

func MakeSphincsPlusStreebog512fParallelXMSS(
	randomize bool,
	workers int,
) *Parameters {

	params := MakeSphincsPlusStreebog512fParallelFORS(
		randomize,
		workers,
		workers,
	)

	params.XMSSWorkers = params.Workers

	return params
}
