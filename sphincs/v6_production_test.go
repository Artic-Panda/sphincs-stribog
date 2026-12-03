package sphincs

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

// Ensure the production constructor reproduces exactly the V6 research profile.
func TestProductionV6MatchesResearch(t *testing.T) {
	profile := securityProfile{"V6", 40, 9, 54, 172544}
	for _, workers := range []int{1, 2, 4, 8, 12, 16, 24} {
		for _, randomize := range []bool{false, true} {
			want := profile.params(randomize, workers)
			got := parameters.MakeSphincsPlusStreebog512fParallelFORS40(randomize, workers, workers)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("profile mismatch: workers=%d randomize=%t", workers, randomize)
			}
		}
	}
	research := profile.params(false, 1)
	production := parameters.MakeSphincsPlusStreebog512fParallelFORS40(false, 8, 8)
	sk, pk := Spx_keygen(research)
	msg := []byte("V6 production equivalence")
	a, err := Spx_sign(research, msg, sk).SerializeSignature()
	if err != nil {
		t.Fatal(err)
	}
	sig := Spx_sign(production, msg, sk)
	b, err := sig.SerializeSignature()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 172544 || !bytes.Equal(a, b) || !Spx_verify(production, msg, sig, pk) {
		t.Fatal("production V6 differs from research V6")
	}
}
