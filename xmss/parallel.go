package xmss

import (
	"sync"

	"github.com/kasperdi/SPHINCSPLUS-golang/address"
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
	"github.com/kasperdi/SPHINCSPLUS-golang/wots"
)

// xmssAuthParallel вычисляет путь аутентификации
// с параллельной генерацией листьев XMSS.
func xmssAuthParallel(
	params *parameters.Parameters,
	SKseed []byte,
	idx int,
	PKseed []byte,
	adrs *address.ADRS,
) []byte {

	leafCount := 1 << params.Hprime
	taskCount := leafCount - 1

	workers := params.XMSSWorkers

	if workers > taskCount {
		workers = taskCount
	}

	if workers < 1 {
		workers = 1
	}

	// Локальная копия параметров.
	// Исключаем вложенный параллелизм WOTS+.
	localParams := *params
	localParams.Workers = 1

	// Массив открытых ключей WOTS+.
	leaves := make([][]byte, leafCount)

	var wg sync.WaitGroup

	// Этап 1. Параллельное вычисление листьев.
	for worker := 0; worker < workers; worker++ {

		start := worker * taskCount / workers
		end := (worker + 1) * taskCount / workers

		localADRS := adrs.Copy()

		wg.Add(1)

		go func(start, end int, localADRS *address.ADRS) {
			defer wg.Done()

			for task := start; task < end; task++ {

				leafIndex := task

				// Пропускаем лист, используемый
				// непосредственно для подписания.
				if leafIndex >= idx {
					leafIndex++
				}

				localADRS.SetType(address.WOTS_HASH)

				localADRS.SetKeyPairAddress(
					leafIndex,
				)

				leaves[leafIndex] = wots.Wots_PKgen(
					&localParams,
					SKseed,
					PKseed,
					localADRS,
				)
			}

		}(start, end, localADRS)
	}

	wg.Wait()

	// Этап 2. Формирование пути аутентификации.
	auth := make(
		[]byte,
		params.Hprime*params.N,
	)

	treeADRS := adrs.Copy()
	treeADRS.SetType(address.TREE)

	buffer := make([]byte, 2*params.N)

	for height := 0; height < params.Hprime; height++ {

		// Начальный индекс соседнего поддерева.
		start := ((idx >> height) ^ 1) << height

		width := 1 << height

		nodes := leaves[start : start+width]

		// Последовательное объединение узлов
		// внутри выбранного поддерева.
		for level := 1; width > 1; level++ {

			treeADRS.SetTreeHeight(level)

			for j := 0; j < width; j += 2 {

				treeADRS.SetTreeIndex(
					(start >> level) + j/2,
				)

				copy(
					buffer[:params.N],
					nodes[j],
				)

				copy(
					buffer[params.N:],
					nodes[j+1],
				)

				nodes[j/2] = params.Tweak.H(
					PKseed,
					treeADRS,
					buffer,
				)
			}

			width /= 2
		}

		// Сохранение корня соседнего поддерева.
		copy(
			auth[height*params.N:(height+1)*params.N],
			nodes[0],
		)
	}

	return auth
}
