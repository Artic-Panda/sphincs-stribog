package sphincs

import (
	"runtime"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

type documentBenchmarkSize struct {
	name string
	size int
}

var documentBenchmarkSizes = []documentBenchmarkSize{
	{"13B", 13},
	{"1KiB", 1024},
	{"100KiB", 100 * 1024},
	{"1MiB", 1024 * 1024},
	{"10MiB", 10 * 1024 * 1024},
	{"30MiB", 30 * 1024 * 1024},
}

func makeBenchmarkDocument(size int) []byte {
	if size == 13 {
		return []byte("Test document")
	}

	document := make([]byte, size)

	for i := range document {
		document[i] = byte(i % 251)
	}

	return document
}

func BenchmarkDocumentSign(b *testing.B) {
	for _, item := range documentBenchmarkSizes {
		b.Run(item.name, func(b *testing.B) {
			workers := runtime.GOMAXPROCS(0)

			params := parameters.
				MakeSphincsPlusStreebog512fParallelFORS(
					true, workers, workers,
				)

			document := makeBenchmarkDocument(item.size)
			sk, pk := Spx_keygen(params)

			var signature *SPHINCS_SIG

			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				signature = Spx_sign(
					params, document, sk,
				)
			}

			b.StopTimer()

			if signature == nil ||
				!Spx_verify(params, document, signature, pk) {
				b.Fatal("signature verification failed")
			}
		})
	}
}

func BenchmarkDocumentVerify(b *testing.B) {
	for _, item := range documentBenchmarkSizes {
		b.Run(item.name, func(b *testing.B) {
			workers := runtime.GOMAXPROCS(0)

			params := parameters.
				MakeSphincsPlusStreebog512fParallelFORS(
					true, workers, workers,
				)

			document := makeBenchmarkDocument(item.size)

			sk, pk := Spx_keygen(params)
			signature := Spx_sign(params, document, sk)

			if !Spx_verify(params, document, signature, pk) {
				b.Fatal("initial verification failed")
			}

			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				if !Spx_verify(
					params, document, signature, pk,
				) {
					b.Fatal("signature verification failed")
				}
			}
		})
	}
}
