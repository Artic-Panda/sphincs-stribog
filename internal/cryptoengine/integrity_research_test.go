package cryptoengine

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"testing"
)

// TestResearchSignatureIntegrity uses only locally generated disposable keys
// and messages. Production implementation is not modified.
func TestResearchSignatureIntegrity(t *testing.T) {
	if os.Getenv("SPX_RUN_INTEGRITY") != "1" {
		t.Skip("Enable SPX_RUN_INTEGRITY=1")
	}
	const keys = 4
	const signaturesPerKey = 2
	const mutationsPerRegion = 4
	e, err := New(8)
	if err != nil {
		t.Fatal(err)
	}
	p := e.params
	n, k, a, d, hp, l := p.N, p.K, p.A, p.D, p.Hprime, p.Len
	if n != 64 || k != 40 || a != 9 || d != 17 || hp != 4 || l != 131 {
		t.Fatal("unexpected V6 profile")
	}
	forsEnd := n + k*(a+1)*n
	layerSize := (l + hp) * n
	if forsEnd+d*layerSize != SignatureSize {
		t.Fatal("invalid layout")
	}

	type span struct{ start, end int }
	type region struct {
		name     string
		spans    []span
		rejected int
	}
	regions := []region{
		{name: "R", spans: []span{{0, n}}},
		{name: "FORS_secret"},
		{name: "FORS_auth"},
		{name: "WOTS_signature"},
		{name: "XMSS_auth"},
	}
	for i := 0; i < k; i++ {
		off := n + i*(a+1)*n
		regions[1].spans = append(regions[1].spans, span{off, off + n})
		regions[2].spans = append(regions[2].spans, span{off + n, off + (a+1)*n})
	}
	for i := 0; i < d; i++ {
		off := forsEnd + i*layerSize
		regions[3].spans = append(regions[3].spans, span{off, off + l*n})
		regions[4].spans = append(regions[4].spans, span{off + l*n, off + layerSize})
	}
	rng := rand.New(rand.NewSource(20261206))
	controls := 0
	keyFaults := []struct {
		name     string
		offset   int
		rejected int
	}{
		{"SKseed", 0, 0}, {"PKseed", 2 * n, 0}, {"PKroot", 3 * n, 0},
	}
	fmt.Println("integrity,region,key_index,signature_index,trial,byte_offset,bit,rejected")
	fmt.Println("selfcheck,field,key_index,byte_offset,bit,rejected")
	for ki := 0; ki < keys; ki++ {
		kp, err := e.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		for si := 0; si < signaturesPerKey; si++ {
			msg := []byte(fmt.Sprintf("SPX-RESEARCH-INTEGRITY-V1/%d/%d", ki, si))
			sig, err := e.Sign(msg, kp.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			valid, err := e.Verify(msg, sig, kp.PublicKey)
			if err != nil || !valid {
				t.Fatalf("valid control failed: %v", err)
			}
			controls++
			for ri := range regions {
				r := &regions[ri]
				used := make(map[int]bool)
				for trial := 0; trial < mutationsPerRegion; trial++ {
					var offset, bit int
					for {
						s := r.spans[rng.Intn(len(r.spans))]
						offset = s.start + rng.Intn(s.end-s.start)
						bit = rng.Intn(8)
						pos := 8*offset + bit
						if !used[pos] {
							used[pos] = true
							break
						}
					}
					altered := bytes.Clone(sig)
					altered[offset] ^= byte(1 << bit)
					valid, err := e.Verify(msg, altered, kp.PublicKey)
					// The byte length is unchanged. The cryptographic check,
					// not a structural length error, must reject the input.
					rejected := err == nil && !valid
					fmt.Printf("integrity,%s,%d,%d,%d,%d,%d,%t\n", r.name, ki, si, trial, offset, bit, rejected)
					if !rejected {
						t.Fatalf("mutation not rejected: %s, error=%v", r.name, err)
					}
					r.rejected++
				}
			}
		}
		// Model inconsistent raw secret-key data AFTER the decryption boundary.
		// This exercises Engine.Sign's actual self-verification rejection branch.
		// It is not physical fault injection and does not bypass key-container checks.
		for fi := range keyFaults {
			f := &keyFaults[fi]
			damaged := bytes.Clone(kp.PrivateKey)
			offset := f.offset + rng.Intn(n)
			bit := rng.Intn(8)
			damaged[offset] ^= byte(1 << bit)
			sig, err := e.Sign([]byte("SPX-RESEARCH-SELFCHECK-V1"), damaged)
			rejected := err != nil && err.Error() == "generated signature verification failed" && len(sig) == 0
			clear(damaged)
			fmt.Printf("selfcheck,%s,%d,%d,%d,%t\n", f.name, ki, offset, bit, rejected)
			if !rejected {
				t.Fatalf("unexpected selfcheck outcome for %s: %v", f.name, err)
			}
			f.rejected++
		}
		clear(kp.PrivateKey)
	}
	fmt.Printf("ValidControls=%d\n", controls)
	for _, r := range regions {
		fmt.Printf("IntegritySummary,%s,%d,%d\n", r.name, keys*signaturesPerKey*mutationsPerRegion, r.rejected)
	}
	for _, f := range keyFaults {
		fmt.Printf("SelfcheckSummary,%s,%d,%d\n", f.name, keys, f.rejected)
	}
	fmt.Println("IntegrityExperimentComplete=PASS")
}
