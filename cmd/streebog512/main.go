package main

import (
	"fmt"
	"log"
	"runtime"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
	"github.com/kasperdi/SPHINCSPLUS-golang/sphincs"
)

func main() {
	// Информация об экспериментальном стенде
	fmt.Println("SPHINCS+ Streebog-512f-simple")
	fmt.Println("--------------------------------")
	fmt.Println("Go version:", runtime.Version())
	fmt.Println("OS:", runtime.GOOS)
	fmt.Println("Architecture:", runtime.GOARCH)
	fmt.Println("Logical CPUs:", runtime.NumCPU())

	// Выбор параметров алгоритма
	params := parameters.MakeSphincsPlusStreebog512fSimple(true)

	fmt.Println("\n========== PARAMETERS ==========")
	fmt.Println("n:", params.N)
	fmt.Println("w:", params.W)
	fmt.Println("h:", params.H)
	fmt.Println("d:", params.D)
	fmt.Println("k:", params.K)
	fmt.Println("a:", params.A)
	fmt.Println("WOTS+ len1:", params.Len1)
	fmt.Println("WOTS+ len2:", params.Len2)
	fmt.Println("WOTS+ len:", params.Len)

	message := []byte("Test document")

	// Генерация ключевой пары
	fmt.Println("\nGenerating keys...")

	start := time.Now()
	sk, pk := sphincs.Spx_keygen(params)
	keygenTime := time.Since(start)

	// Формирование электронной подписи
	fmt.Println("Signing document...")

	start = time.Now()
	signature := sphincs.Spx_sign(params, message, sk)
	signTime := time.Since(start)

	// Проверка электронной подписи
	fmt.Println("Verifying signature...")

	start = time.Now()
	valid := sphincs.Spx_verify(
		params, message, signature, pk,
	)
	verifyTime := time.Since(start)

	// Проверка изменённого документа
	modifiedMessage := []byte("Modified document")

	modifiedValid := sphincs.Spx_verify(
		params, modifiedMessage, signature, pk,
	)

	// Сериализация криптографических данных
	sigBytes, err := signature.SerializeSignature()
	if err != nil {
		log.Fatal(err)
	}

	pkBytes, err := pk.SerializePK()
	if err != nil {
		log.Fatal(err)
	}

	skBytes, err := sk.SerializeSK()
	if err != nil {
		log.Fatal(err)
	}

	// Вывод результатов
	fmt.Println("\n========== RESULTS ==========")

	fmt.Println("Key generation:", keygenTime)
	fmt.Println("Signing:", signTime)
	fmt.Println("Verification:", verifyTime)

	fmt.Println("Public key size:", len(pkBytes), "bytes")
	fmt.Println("Secret key size:", len(skBytes), "bytes")
	fmt.Println("Signature size:", len(sigBytes), "bytes")

	fmt.Println("Original document valid:", valid)
	fmt.Println("Modified document valid:", modifiedValid)

	if !valid || modifiedValid {
		log.Fatal("TEST FAILED")
	}

	fmt.Println("\nTEST PASSED")
}
