package parameters

import "github.com/kasperdi/SPHINCSPLUS-golang/tweakable"

// MakeSphincsPlusStreebog512fParallelFORS40 constructs experimental V6.
// V4 and V6 must use independently generated key pairs. The V4 constructor
// is intentionally unchanged so historical experiments remain reproducible.
func MakeSphincsPlusStreebog512fParallelFORS40(randomize bool, wotsWorkers, forsWorkers int) *Parameters {
	p := MakeSphincsPlus(64, 16, 68, 17, 40, 9, "SHAKE256-simple", randomize)
	m := (p.K*p.A+7)/8 + (p.H-p.Hprime+7)/8 + (p.Hprime+7)/8
	p.Tweak = &tweakable.Streebog512Tweak{N: p.N, MessageDigestLength: m}
	if wotsWorkers < 1 {
		wotsWorkers = 1
	}
	if forsWorkers < 1 {
		forsWorkers = 1
	}
	p.Workers = wotsWorkers
	p.FORSWorkers = forsWorkers
	return p
}
