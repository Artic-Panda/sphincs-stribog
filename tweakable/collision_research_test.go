package tweakable

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"
)

// Only 8, 12 and 16-bit truncated outputs are studied; not full digest collisions.
func TestResearchTruncatedCollisions(t *testing.T) {
	if os.Getenv("SPX_RUN_COLLISIONS") != "1" {
		t.Skip("Enable SPX_RUN_COLLISIONS=1")
	}
	const trials = 200
	h := &Streebog512Tweak{N: 64, MessageDigestLength: 54}
	r, seed, root := make([]byte, 64), make([]byte, 64), make([]byte, 64)
	for i := range r {
		r[i] = byte(i)
		seed[i] = byte(i + 64)
		root[i] = byte(i + 128)
	}
	cases := []struct {
		name string
		hash func([]byte) []byte
	}{
		{"Streebog256", func(m []byte) []byte { return streebog256(m) }},
		{"Streebog512", func(m []byte) []byte { return streebog512(m) }},
		{"V6_Hmsg", func(m []byte) []byte { return h.Hmsg(r, seed, root, m) }},
	}
	fmt.Println("collision,case,width_bits,trial,first_repeat_draw")
	for _, c := range cases {
		for _, width := range []int{8, 12, 16} {
			t.Run(fmt.Sprintf("%s_%d", c.name, width), func(t *testing.T) {
				for trial := 0; trial < trials; trial++ {
					seen := make([]bool, 1<<width)
					var m [64]byte
					copy(m[:], []byte("SPX-RESEARCH-COLLISION-V1"))
					binary.BigEndian.PutUint32(m[40:44], uint32(width))
					binary.BigEndian.PutUint32(m[44:48], uint32(trial))
					found := false
					for draw := 1; draw <= (1<<width)+1; draw++ {
						binary.BigEndian.PutUint64(m[56:64], uint64(draw))
						digest := c.hash(m[:])
						if len(digest) < 2 {
							t.Fatal("short output")
						}
						v := int(binary.BigEndian.Uint16(digest[:2])) >> (16 - width)
						if seen[v] {
							fmt.Printf("collision,%s,%d,%d,%d\n", c.name, width, trial, draw)
							found = true
							break
						}
						seen[v] = true
					}
					if !found {
						t.Fatal("no repeat within pigeonhole bound")
					}
				}
			})
		}
	}
	fmt.Println("CollisionExperimentComplete=PASS")
}
