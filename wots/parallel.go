package wots

import (
	"sync"

	"github.com/kasperdi/SPHINCSPLUS-golang/address"
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

// wotsPKgenParallel выполняет параллельное
// вычисление хеш-цепочек открытого ключа WOTS+.
func wotsPKgenParallel(
	params *parameters.Parameters,
	SKseed []byte,
	PKseed []byte,
	adrs *address.ADRS,
) []byte {

	workers := params.Workers

	// Ограничиваем количество рабочих goroutine.
	if workers > params.Len {
		workers = params.Len
	}

	// Буфер для результатов всех хеш-цепочек.
	tmp := make([]byte, params.Len*params.N)

	// Отдельный адрес для объединения результатов.
	wotspkADRS := adrs.Copy()
	wotspkADRS.SetType(address.WOTS_PK)
	wotspkADRS.SetKeyPairAddress(
		adrs.GetKeyPairAddress(),
	)

	var wg sync.WaitGroup

	// Распределяем цепочки между goroutine.
	for worker := 0; worker < workers; worker++ {

		start := worker * params.Len / workers
		end := (worker + 1) * params.Len / workers

		// Каждая goroutine получает свой ADRS.
		localADRS := adrs.Copy()

		wg.Add(1)

		go func(start, end int, localADRS *address.ADRS) {
			defer wg.Done()

			for i := start; i < end; i++ {

				localADRS.SetChainAddress(i)
				localADRS.SetHashAddress(0)

				// Получение секретного элемента.
				sk := params.Tweak.PRF(
					SKseed,
					localADRS,
				)

				// Вычисление хеш-цепочки.
				result := chain(
					params,
					sk,
					0,
					params.W-1,
					PKseed,
					localADRS,
				)

				// Запись в выделенную область буфера.
				copy(
					tmp[i*params.N:(i+1)*params.N],
					result,
				)
			}

		}(start, end, localADRS)
	}

	// Ожидаем завершения всех вычислений.
	wg.Wait()

	// Сохраняем состояние входного ADRS,
	// соответствующее последовательной версии.
	adrs.SetChainAddress(params.Len - 1)
	adrs.SetHashAddress(params.W - 2)

	// Объединяем результаты в открытый ключ.
	return params.Tweak.T_l(
		PKseed,
		wotspkADRS,
		tmp,
	)
}
