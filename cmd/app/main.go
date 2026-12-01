package main

import (
	"runtime"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/gui"
)

func main() {

	runtime.GOMAXPROCS(
		cryptoengine.DefaultWorkers,
	)

	gui.Run()
}
