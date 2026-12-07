package tweakable

import (
	"bytes"
	"fmt"
	"math"
	"math/bits"
	"math/rand"
	"os"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/address"
)

// Test-only, reproducible inputs; never use this PRNG for production keys.
func avalancheResearchBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	_, _ = r.Read(b)
	return b
}

func avalancheResearchFlip(r *rand.Rand, b []byte) []byte {
	c := bytes.Clone(b)
	i := r.Intn(len(c) * 8)
	c[i/8] ^= byte(1 << (i % 8))
	return c
}

func avalancheResearchAddress(r *rand.Rand, typ int) *address.ADRS {
	a := new(address.ADRS)
	a.SetType(typ)
	a.SetTreeAddress(r.Uint64())
	if typ == address.WOTS_HASH || typ == address.WOTS_PK || typ == address.FORS_ROOTS {
		a.SetKeyPairAddress(r.Intn(16))
	}
	if typ == address.WOTS_HASH {
		a.SetChainAddress(r.Intn(131))
		a.SetHashAddress(r.Intn(15))
	}
	if typ == address.TREE {
		a.SetTreeHeight(1)
		a.SetTreeIndex(r.Intn(8))
	}
	return a
}

type avalancheResearchCase struct {
	name        string
	outputBytes int
	pair        func(*rand.Rand) ([]byte, []byte)
}

func TestFinalAvalanche(t *testing.T) {
	if os.Getenv("SPX_RUN_AVALANCHE") != "1" {
		t.Skip("Enable SPX_RUN_AVALANCHE=1")
	}
	const trials = 10000
	const seed int64 = 20261203
	h := &Streebog512Tweak{N: 64, MessageDigestLength: 54}
	cases := []avalancheResearchCase{
		{"Streebog256_message", 32, func(r *rand.Rand) ([]byte, []byte) {
			m := avalancheResearchBytes(r, 64)
			return streebog256(m), streebog256(avalancheResearchFlip(r, m))
		}},
		{"Streebog512_message", 64, func(r *rand.Rand) ([]byte, []byte) {
			m := avalancheResearchBytes(r, 64)
			return streebog512(m), streebog512(avalancheResearchFlip(r, m))
		}},
		{"V6_F_input", 64, func(r *rand.Rand) ([]byte, []byte) {
			p := avalancheResearchBytes(r, 64)
			a := avalancheResearchAddress(r, address.WOTS_HASH)
			m := avalancheResearchBytes(r, 64)
			return h.F(p, a, m), h.F(p, a, avalancheResearchFlip(r, m))
		}},
		{"V6_F_address", 64, func(r *rand.Rand) ([]byte, []byte) {
			p := avalancheResearchBytes(r, 64)
			a := avalancheResearchAddress(r, address.WOTS_HASH)
			m := avalancheResearchBytes(r, 64)
			b := a.Copy()
			// Flip one of the four valid XMSS leaf-index bits.
			b.SetKeyPairAddress(a.GetKeyPairAddress() ^ (1 << r.Intn(4)))
			return h.F(p, a, m), h.F(p, b, m)
		}},
		{"V6_H_input", 64, func(r *rand.Rand) ([]byte, []byte) {
			p := avalancheResearchBytes(r, 64)
			a := avalancheResearchAddress(r, address.TREE)
			m := avalancheResearchBytes(r, 128)
			return h.H(p, a, m), h.H(p, a, avalancheResearchFlip(r, m))
		}},
		{"V6_Tl_WOTS_input", 64, func(r *rand.Rand) ([]byte, []byte) {
			p := avalancheResearchBytes(r, 64)
			a := avalancheResearchAddress(r, address.WOTS_PK)
			m := avalancheResearchBytes(r, 131*64)
			return h.T_l(p, a, m), h.T_l(p, a, avalancheResearchFlip(r, m))
		}},
		{"V6_Tl_FORS_input", 64, func(r *rand.Rand) ([]byte, []byte) {
			p := avalancheResearchBytes(r, 64)
			a := avalancheResearchAddress(r, address.FORS_ROOTS)
			m := avalancheResearchBytes(r, 40*64)
			return h.T_l(p, a, m), h.T_l(p, a, avalancheResearchFlip(r, m))
		}},
		{"V6_PRF_seed", 64, func(r *rand.Rand) ([]byte, []byte) {
			a := avalancheResearchAddress(r, address.WOTS_HASH)
			m := avalancheResearchBytes(r, 64)
			return h.PRF(m, a), h.PRF(avalancheResearchFlip(r, m), a)
		}},
		{"V6_PRFmsg_message", 64, func(r *rand.Rand) ([]byte, []byte) {
			k := avalancheResearchBytes(r, 64)
			opt := avalancheResearchBytes(r, 64)
			m := avalancheResearchBytes(r, 64)
			return h.PRFmsg(k, opt, m), h.PRFmsg(k, opt, avalancheResearchFlip(r, m))
		}},
		{"V6_Hmsg_message", 54, func(r *rand.Rand) ([]byte, []byte) {
			R := avalancheResearchBytes(r, 64)
			p := avalancheResearchBytes(r, 64)
			root := avalancheResearchBytes(r, 64)
			m := avalancheResearchBytes(r, 64)
			return h.Hmsg(R, p, root, m), h.Hmsg(R, p, root, avalancheResearchFlip(r, m))
		}},
	}
	fmt.Printf("ResearchSeed=%d\nTrialsPerCase=%d\nCases=%d\n", seed, trials, len(cases))
	fmt.Println("summary,case,output_bits,pairs,mean_changed_bits,mean_percent,sd_bits,min,max,zero_distance,min_bit_percent,max_bit_percent")
	for idx, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := rand.New(rand.NewSource(seed + int64(idx)))
			n := c.outputBytes * 8
			hist := make([]int, n+1)
			flips := make([]int, n)
			sum, sq := 0, 0
			min, max := n, 0
			for i := 0; i < trials; i++ {
				x, y := c.pair(r)
				if len(x) != c.outputBytes || len(y) != c.outputBytes {
					t.Fatalf("unexpected output length: %d / %d", len(x), len(y))
				}
				d := 0
				for j := range x {
					diff := x[j] ^ y[j]
					d += bits.OnesCount8(diff)
					for b := 0; b < 8; b++ {
						if diff&byte(1<<b) != 0 {
							flips[j*8+b]++
						}
					}
				}
				hist[d]++
				sum += d
				sq += d * d
				if d < min {
					min = d
				}
				if d > max {
					max = d
				}
			}
			mean := float64(sum) / trials
			sd := math.Sqrt((float64(sq) - float64(sum)*mean) / (trials - 1))
			low, high := trials, 0
			for _, v := range flips {
				if v < low {
					low = v
				}
				if v > high {
					high = v
				}
			}
			fmt.Printf("summary,%s,%d,%d,%.8f,%.8f,%.8f,%d,%d,%d,%.8f,%.8f\n",
				c.name, n, trials, mean, 100*mean/float64(n), sd, min, max, hist[0], 100*float64(low)/trials, 100*float64(high)/trials)
			// hist: count at distances 0..n; bits: counts in byte order, LSB first.
			fmt.Printf("hist,%s", c.name)
			for _, v := range hist {
				fmt.Printf(",%d", v)
			}
			fmt.Println()
			fmt.Printf("bits,%s", c.name)
			for _, v := range flips {
				fmt.Printf(",%d", v)
			}
			fmt.Println()
		})
	}
	fmt.Println("AvalancheExperimentComplete=PASS")
}
