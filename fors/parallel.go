package fors

import (
	"sync"

	"github.com/kasperdi/SPHINCSPLUS-golang/address"
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

// forsSignParallel выполняет параллельное
// формирование подписи FORS.
func forsSignParallel(
	params *parameters.Parameters,
	M []byte,
	SKseed []byte,
	PKseed []byte,
	adrs *address.ADRS,
) *FORSSignature {

	workers := params.FORSWorkers

	if workers > params.K {
		workers = params.K
	}

	// Вычисляем индексы один раз.
	indices := message_to_indices(
		M, params.K, params.A,
	)

	// Заранее выделяем память под результат.
	signature := &FORSSignature{
		Forspkauth: make([]*TreePKAUTH, params.K),
	}

	var wg sync.WaitGroup
	var lastADRS *address.ADRS

	for worker := 0; worker < workers; worker++ {

		start := worker * params.K / workers
		end := (worker + 1) * params.K / workers

		// Изолируем изменяемый адрес.
		localADRS := adrs.Copy()

		wg.Add(1)

		go func(start, end int, localADRS *address.ADRS) {
			defer wg.Done()

			for i := start; i < end; i++ {

				// Получение секретного элемента.
				localADRS.SetTreeHeight(0)
				localADRS.SetTreeIndex(
					i*params.T + indices[i],
				)

				privateKeyValue := params.Tweak.PRF(
					SKseed,
					localADRS,
				)

				// Формирование пути аутентификации.
				auth := make(
					[]byte,
					params.A*params.N,
				)

				for j := 0; j < params.A; j++ {

					s := (indices[i] >> j) ^ 1

					startIndex := i*params.T +
						s*(1<<j)

					node := Fors_treehash(
						params,
						SKseed,
						startIndex,
						j,
						PKseed,
						localADRS,
					)

					copy(
						auth[j*params.N:(j+1)*params.N],
						node,
					)
				}

				// Сохраняем результат строго
				// по индексу дерева.
				signature.Forspkauth[i] = &TreePKAUTH{
					PrivateKeyValue: privateKeyValue,
					AUTH:            auth,
				}
			}

			// Запоминаем итоговый адрес последнего дерева.
			if end == params.K {
				lastADRS = localADRS
			}

		}(start, end, localADRS)
	}

	wg.Wait()

	// Восстанавливаем состояние ADRS,
	// соответствующее последовательной реализации.
	adrs.SetTreeHeight(lastADRS.GetTreeHeight())
	adrs.SetTreeIndex(lastADRS.GetTreeIndex())

	return signature
}
