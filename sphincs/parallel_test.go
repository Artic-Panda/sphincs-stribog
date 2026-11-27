package sphincs

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/hypertree"
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

func TestStreebog512Parallel(t *testing.T) {

	// Отключаем рандомизацию исключительно
	// для воспроизводимого сравнения подписей.
	sequential :=
		parameters.MakeSphincsPlusStreebog512fSimple(false)

	message := []byte("Test document")

	// Создаём общую ключевую пару.
	sk, pk := Spx_keygen(sequential)

	// Получаем эталонную последовательную подпись.
	reference := Spx_sign(
		sequential,
		message,
		sk,
	)

	referenceBytes, err := reference.SerializeSignature()
	if err != nil {
		t.Fatal(err)
	}

	workerCounts := []int{1, 2, 4, 8, 12, 16, 24}

	for _, workers := range workerCounts {

		t.Run(fmt.Sprintf("Workers_%d", workers),
			func(t *testing.T) {

				parallel :=
					parameters.MakeSphincsPlusStreebog512fParallel(
						false,
						workers,
					)

				// Проверяем совпадение корней деревьев.
				root := hypertree.Ht_PKgen(
					parallel,
					sk.SKseed,
					sk.PKseed,
				)

				if !bytes.Equal(root, pk.PKroot) {
					t.Fatal("Public key root mismatch")
				}

				// Формируем параллельную подпись.
				signature := Spx_sign(
					parallel,
					message,
					sk,
				)

				data, err := signature.SerializeSignature()
				if err != nil {
					t.Fatal(err)
				}

				// Побайтовое сравнение подписей.
				if !bytes.Equal(data, referenceBytes) {
					t.Fatal("Signature mismatch")
				}

				// Проверка параллельной подписи
				// последовательным алгоритмом.
				if !Spx_verify(
					sequential,
					message,
					signature,
					pk,
				) {
					t.Fatal("Parallel signature rejected")
				}

				// Обратная проверка совместимости.
				if !Spx_verify(
					parallel,
					message,
					reference,
					pk,
				) {
					t.Fatal("Sequential signature rejected")
				}

				// Проверяем обнаружение изменения.
				modified := []byte("Modified document")

				if Spx_verify(
					parallel,
					modified,
					signature,
					pk,
				) {
					t.Fatal("Modified message accepted")
				}
			})
	}
}

func TestStreebog512ParallelFORS(t *testing.T) {

	// Отключаем рандомизацию исключительно
	// для воспроизводимого сравнения подписей.
	sequential :=
		parameters.MakeSphincsPlusStreebog512fSimple(false)

	message := []byte("Test document")

	// Создаём общую ключевую пару.
	sk, pk := Spx_keygen(sequential)

	// Получаем эталонную последовательную подпись.
	reference := Spx_sign(
		sequential,
		message,
		sk,
	)

	referenceBytes, err := reference.SerializeSignature()
	if err != nil {
		t.Fatal(err)
	}

	workerCounts := []int{1, 2, 4, 8, 12, 16, 24}

	for _, workers := range workerCounts {

		t.Run(fmt.Sprintf("Workers_%d", workers),
			func(t *testing.T) {

				parallel :=
					parameters.MakeSphincsPlusStreebog512fParallelFORS(
						false,
						workers,
						workers,
					)

				// Проверяем совпадение корней деревьев.
				root := hypertree.Ht_PKgen(
					parallel,
					sk.SKseed,
					sk.PKseed,
				)

				if !bytes.Equal(root, pk.PKroot) {
					t.Fatal("Public key root mismatch")
				}

				// Формируем параллельную подпись.
				signature := Spx_sign(
					parallel,
					message,
					sk,
				)

				data, err := signature.SerializeSignature()
				if err != nil {
					t.Fatal(err)
				}

				// Побайтовое сравнение подписей.
				if !bytes.Equal(data, referenceBytes) {
					t.Fatal("Signature mismatch")
				}

				// Проверка параллельной подписи
				// последовательным алгоритмом.
				if !Spx_verify(
					sequential,
					message,
					signature,
					pk,
				) {
					t.Fatal("Parallel signature rejected")
				}

				// Обратная проверка совместимости.
				if !Spx_verify(
					parallel,
					message,
					reference,
					pk,
				) {
					t.Fatal("Sequential signature rejected")
				}

				// Проверяем обнаружение изменения.
				modified := []byte("Modified document")

				if Spx_verify(
					parallel,
					modified,
					signature,
					pk,
				) {
					t.Fatal("Modified message accepted")
				}
			})
	}
}

func TestStreebog512ParallelXMSS(t *testing.T) {

	// Отключаем рандомизацию исключительно
	// для воспроизводимого сравнения подписей.
	sequential :=
		parameters.MakeSphincsPlusStreebog512fSimple(false)

	message := []byte("Test document")

	// Создаём общую ключевую пару.
	sk, pk := Spx_keygen(sequential)

	// Получаем эталонную последовательную подпись.
	reference := Spx_sign(
		sequential,
		message,
		sk,
	)

	referenceBytes, err := reference.SerializeSignature()
	if err != nil {
		t.Fatal(err)
	}

	workerCounts := []int{1, 2, 4, 8, 12, 16, 24}

	for _, workers := range workerCounts {

		t.Run(fmt.Sprintf("Workers_%d", workers),
			func(t *testing.T) {

				parallel :=
					parameters.MakeSphincsPlusStreebog512fParallelXMSS(
						false,
						workers,
					)

				// Проверяем совпадение корней деревьев.
				root := hypertree.Ht_PKgen(
					parallel,
					sk.SKseed,
					sk.PKseed,
				)

				if !bytes.Equal(root, pk.PKroot) {
					t.Fatal("Public key root mismatch")
				}

				// Формируем параллельную подпись.
				signature := Spx_sign(
					parallel,
					message,
					sk,
				)

				data, err := signature.SerializeSignature()
				if err != nil {
					t.Fatal(err)
				}

				// Побайтовое сравнение подписей.
				if !bytes.Equal(data, referenceBytes) {
					t.Fatal("Signature mismatch")
				}

				// Проверка параллельной подписи
				// последовательным алгоритмом.
				if !Spx_verify(
					sequential,
					message,
					signature,
					pk,
				) {
					t.Fatal("Parallel signature rejected")
				}

				// Обратная проверка совместимости.
				if !Spx_verify(
					parallel,
					message,
					reference,
					pk,
				) {
					t.Fatal("Sequential signature rejected")
				}

				// Проверяем обнаружение изменения.
				modified := []byte("Modified document")

				if Spx_verify(
					parallel,
					modified,
					signature,
					pk,
				) {
					t.Fatal("Modified message accepted")
				}
			})
	}
}
