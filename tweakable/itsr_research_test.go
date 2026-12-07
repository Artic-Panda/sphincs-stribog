package tweakable

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"
)

// TestResearchITSRProjection studies a reduced projection of the real V6 Hmsg.
// This is an experiment on coverage of abstract leaf indices, not on forging
// signatures, and does not change any production parameters.
func TestResearchITSRProjection(t *testing.T) {
	if os.Getenv("SPX_RUN_ITSR") != "1" {
		t.Skip("Enable SPX_RUN_ITSR=1")
	}
	const trials = 3000
	checkpoints := []int{16, 64, 256}
	profiles := []struct {
		name    string
		h, k, a int
	}{
		{"base", 4, 3, 2},
		{"more_trees", 4, 4, 2},
		{"taller_trees", 4, 3, 3},
		{"more_instances", 6, 3, 2},
	}
	f := &Streebog512Tweak{N: 64, MessageDigestLength: 54}
	r, seed, root := make([]byte, 64), make([]byte, 64), make([]byte, 64)
	for i := range r {
		r[i], seed[i], root[i] = byte(i), byte(i+64), byte(i+128)
	}
	fmt.Println("itsr,profile,h,k,a,q,trials,covered")
	fmt.Println("itsr_gamma,profile,q,gamma,trials,covered")
	for profileIndex, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			totals := make([][]int, len(checkpoints))
			hits := make([][]int, len(checkpoints))
			for i, q := range checkpoints {
				totals[i], hits[i] = make([]int, q+1), make([]int, q+1)
			}
			var m [64]byte
			copy(m[:], []byte("SPX-RESEARCH-ITSR-V1"))
			binary.BigEndian.PutUint32(m[40:44], uint32(profileIndex))
			// Use the first h+k*a digest bits; the projection fits in 32 bits.
			if p.h+p.k*p.a > 32 {
				t.Fatal("invalid projection width")
			}
			instance := func(v uint32) uint32 { return v >> (32 - p.h) }
			leaf := func(v uint32, i int) uint32 {
				return (v >> (32 - p.h - (i+1)*p.a)) & uint32((1<<p.a)-1)
			}
			digest := func(draw int) uint32 {
				binary.BigEndian.PutUint64(m[56:64], uint64(draw))
				out := f.Hmsg(r, seed, root, m[:])
				if len(out) != 54 {
					t.Fatalf("unexpected Hmsg length: %d", len(out))
				}
				return binary.BigEndian.Uint32(out[:4])
			}
			for trial := 0; trial < trials; trial++ {
				binary.BigEndian.PutUint32(m[44:48], uint32(trial))
				target := digest(0)
				targetInstance := instance(target)
				// A bit is set once a history digest with the same instance
				// matches the target leaf in the corresponding abstract tree.
				var mask uint32
				all := uint32((1 << p.k) - 1)
				gamma, cp := 0, 0
				for draw := 1; draw <= checkpoints[len(checkpoints)-1]; draw++ {
					v := digest(draw)
					if instance(v) == targetInstance {
						gamma++
						for i := 0; i < p.k; i++ {
							if leaf(v, i) == leaf(target, i) {
								mask |= 1 << i
							}
						}
					}
					if draw == checkpoints[cp] {
						totals[cp][gamma]++
						if mask == all {
							hits[cp][gamma]++
						}
						cp++
						if cp == len(checkpoints) {
							break
						}
					}
				}
			}
			previous := 0
			for i, q := range checkpoints {
				total, covered := 0, 0
				for gamma, count := range totals[i] {
					total += count
					covered += hits[i][gamma]
					if hits[i][gamma] > count || (gamma == 0 && hits[i][gamma] != 0) {
						t.Fatal("inconsistent coverage counters")
					}
				}
				if total != trials || covered < previous {
					t.Fatal("inconsistent trial totals")
				}
				previous = covered
				fmt.Printf("itsr,%s,%d,%d,%d,%d,%d,%d\n", p.name, p.h, p.k, p.a, q, total, covered)
				for gamma, count := range totals[i] {
					if count != 0 {
						fmt.Printf("itsr_gamma,%s,%d,%d,%d,%d\n", p.name, q, gamma, count, hits[i][gamma])
					}
				}
			}
		})
	}
	if !t.Failed() {
		fmt.Println("ITSRExperimentComplete=PASS")
	}
}
