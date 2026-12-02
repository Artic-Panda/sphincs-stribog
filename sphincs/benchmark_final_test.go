package sphincs

import (
	"runtime"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

type finalBenchmarkVariant struct {
	name       string
	makeParams func() *parameters.Parameters
}

func finalBenchmarkVariants() []finalBenchmarkVariant {
	return []finalBenchmarkVariant{
		{
			"V0",
			func() *parameters.Parameters {
				return parameters.
					MakeSphincsPlusSHAKE256256fSimple(true)
			},
		},
		{
			"V1",
			func() *parameters.Parameters {
				return parameters.
					MakeSphincsPlusStreebog256fSimple(true)
			},
		},
		{
			"V2",
			func() *parameters.Parameters {
				return parameters.
					MakeSphincsPlusStreebog512fSimple(true)
			},
		},
		{
			"V3",
			func() *parameters.Parameters {
				workers := runtime.GOMAXPROCS(0)

				return parameters.
					MakeSphincsPlusStreebog512fParallel(
						true, workers,
					)
			},
		},
		{
			"V4",
			func() *parameters.Parameters {
				workers := runtime.GOMAXPROCS(0)

				return parameters.
					MakeSphincsPlusStreebog512fParallelFORS(
						true, workers, workers,
					)
			},
		},
		{
			"V5",
			func() *parameters.Parameters {
				workers := runtime.GOMAXPROCS(0)

				return parameters.
					MakeSphincsPlusStreebog512fParallelXMSS(
						true, workers,
					)
			},
		},
	}
}

// BenchmarkFinalKeygen измеряет генерацию
// новой ключевой пары.
func BenchmarkFinalKeygen(b *testing.B) {

	for _, variant := range finalBenchmarkVariants() {

		b.Run(variant.name, func(b *testing.B) {

			params := variant.makeParams()

			var sk *SPHINCS_SK
			var pk *SPHINCS_PK

			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				sk, pk = Spx_keygen(params)
			}

			b.StopTimer()

			if sk == nil || pk == nil {
				b.Fatal("key generation failed")
			}
		})
	}
}

// BenchmarkFinalVerify измеряет проверку
// заранее сформированной корректной подписи.
func BenchmarkFinalVerify(b *testing.B) {

	for _, variant := range finalBenchmarkVariants() {

		b.Run(variant.name, func(b *testing.B) {

			params := variant.makeParams()

			message := []byte("Test document")

			// Подготовка данных не входит
			// в измеряемое время.
			sk, pk := Spx_keygen(params)

			signature := Spx_sign(
				params,
				message,
				sk,
			)

			if !Spx_verify(
				params,
				message,
				signature,
				pk,
			) {
				b.Fatal("initial verification failed")
			}

			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {

				valid := Spx_verify(
					params,
					message,
					signature,
					pk,
				)

				if !valid {
					b.Fatal("signature verification failed")
				}
			}
		})
	}
}
