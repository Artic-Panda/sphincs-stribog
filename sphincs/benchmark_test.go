package sphincs

import (
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"

	"runtime"
)

func benchmarkSign(b *testing.B, params *parameters.Parameters) {
	message := []byte("Test document")

	// Генерация ключей не входит
	// в измеряемое время подписания.
	sk, _ := Spx_keygen(params)

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		Spx_sign(params, message, sk)
	}
}

func BenchmarkSHAKE256Sign(b *testing.B) {
	params := parameters.MakeSphincsPlusSHAKE256256fSimple(true)
	benchmarkSign(b, params)
}

func BenchmarkStreebog256Sign(b *testing.B) {
	params := parameters.MakeSphincsPlusStreebog256fSimple(true)
	benchmarkSign(b, params)
}

func BenchmarkStreebog512Sign(b *testing.B) {
	params := parameters.MakeSphincsPlusStreebog512fSimple(true)
	benchmarkSign(b, params)
}

func BenchmarkStreebog512ParallelSign(b *testing.B) {

	workers := runtime.GOMAXPROCS(0)

	params :=
		parameters.MakeSphincsPlusStreebog512fParallel(
			true,
			workers,
		)

	benchmarkSign(b, params)
}

func BenchmarkStreebog512ParallelFORSSign(b *testing.B) {

	workers := runtime.GOMAXPROCS(0)

	params :=
		parameters.MakeSphincsPlusStreebog512fParallelFORS(
			true,
			workers,
			workers,
		)

	benchmarkSign(b, params)
}


func BenchmarkStreebog512ParallelXMSSSign(b *testing.B) {

	workers := runtime.GOMAXPROCS(0)

	params :=
		parameters.MakeSphincsPlusStreebog512fParallelXMSS(
			true,
			workers,
		)

	benchmarkSign(b, params)
}
