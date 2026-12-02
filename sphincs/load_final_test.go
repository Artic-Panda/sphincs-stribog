package sphincs

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

func TestFinalSequentialLoad(t *testing.T) {
	if os.Getenv("SPX_RUN_LOAD") != "1" {
		t.Skip("Enable SPX_RUN_LOAD=1")
	}

	const (
		iterations = 100
		size       = 100 * 1024
	)

	workers := runtime.GOMAXPROCS(0)

	params := parameters.
		MakeSphincsPlusStreebog512fParallelFORS(
			true, workers, workers,
		)

	sk, pk := Spx_keygen(params)

	document := make([]byte, size)

	for i := range document {
		document[i] = byte(i % 251)
	}

	// Прогрев.
	signature := Spx_sign(params, document, sk)

	if !Spx_verify(params, document, signature, pk) {
		t.Fatal("warm-up verification failed")
	}

	signature = nil

	// Начальное состояние памяти.
	runtime.GC()

	var before runtime.MemStats
	var after runtime.MemStats

	runtime.ReadMemStats(&before)

	goroutinesBefore := runtime.NumGoroutine()

	fmt.Printf("Workers=%d\n", workers)
	fmt.Printf("DocumentBytes=%d\n", size)
	fmt.Printf("Iterations=%d\n", iterations)

	fmt.Println("iteration,sign_ns,verify_ns,valid")

	totalStart := time.Now()

	for i := 1; i <= iterations; i++ {

		// Уникальное содержимое каждого документа.
		binary.BigEndian.PutUint64(
			document[:8],
			uint64(i),
		)

		signStart := time.Now()

		sig := Spx_sign(
			params, document, sk,
		)

		signElapsed := time.Since(signStart)

		if sig == nil {
			t.Fatalf("sign failed: iteration %d", i)
		}

		verifyStart := time.Now()

		valid := Spx_verify(
			params, document, sig, pk,
		)

		verifyElapsed := time.Since(verifyStart)

		fmt.Printf(
			"%d,%d,%d,%t\n",
			i,
			signElapsed.Nanoseconds(),
			verifyElapsed.Nanoseconds(),
			valid,
		)

		if !valid {
			t.Fatalf(
				"verification failed: iteration %d",
				i,
			)
		}
	}

	totalElapsed := time.Since(totalStart)

	// Итоговое состояние памяти после GC.
	runtime.GC()
	runtime.ReadMemStats(&after)

	goroutinesAfter := runtime.NumGoroutine()

	// Сохраняем одинаковый набор основных
	// объектов при измерениях памяти.
	runtime.KeepAlive(sk)
	runtime.KeepAlive(pk)
	runtime.KeepAlive(params)
	runtime.KeepAlive(document)

	fmt.Println("===== SUMMARY =====")

	fmt.Printf("SuccessfulPairs=%d\n", iterations)

	fmt.Printf(
		"TotalElapsedNs=%d\n",
		totalElapsed.Nanoseconds(),
	)

	fmt.Printf(
		"HeapAllocBefore=%d\n",
		before.HeapAlloc,
	)

	fmt.Printf(
		"HeapAllocAfter=%d\n",
		after.HeapAlloc,
	)

	fmt.Printf(
		"TotalAllocatedBytes=%d\n",
		after.TotalAlloc-before.TotalAlloc,
	)

	fmt.Printf(
		"GCCountDelta=%d\n",
		after.NumGC-before.NumGC,
	)

	fmt.Printf(
		"GoroutinesBefore=%d\n",
		goroutinesBefore,
	)

	fmt.Printf(
		"GoroutinesAfter=%d\n",
		goroutinesAfter,
	)
}
