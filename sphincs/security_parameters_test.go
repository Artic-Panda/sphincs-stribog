package sphincs

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
	"github.com/kasperdi/SPHINCSPLUS-golang/tweakable"
)

// Experimental profiles only. Never reuse a key across different profiles.
type securityProfile struct {
	name                              string
	k, a, digestBytes, signatureBytes int
}

var securityProfiles = []securityProfile{
	{"V4", 35, 9, 49, 169344},
	{"V6", 40, 9, 54, 172544},
	{"V7", 48, 9, 63, 177664},
	{"V8", 35, 10, 53, 171584},
}

func (v securityProfile) params(randomize bool, workers int) *parameters.Parameters {
	if v.name == "V4" {
		return parameters.MakeSphincsPlusStreebog512fParallelFORS(randomize, workers, workers)
	}
	p := parameters.MakeSphincsPlus(64, 16, 68, 17, v.k, v.a, "SHAKE256-simple", randomize)
	m := (p.K*p.A+7)/8 + (p.H-p.Hprime+7)/8 + (p.Hprime+7)/8
	p.Tweak = &tweakable.Streebog512Tweak{N: p.N, MessageDigestLength: m}
	p.Workers = workers
	p.FORSWorkers = workers
	return p
}

func TestSecurityParameterProfiles(t *testing.T) {
	for _, v := range securityProfiles {
		t.Run(v.name, func(t *testing.T) {
			seq := v.params(false, 1)
			par := v.params(false, 8)
			if par.K != v.k || par.A != v.a || par.LogT != v.a || par.T != 1<<v.a || par.N != 64 || par.H != 68 || par.D != 17 || par.Hprime != 4 || par.Len != 131 || par.W != 16 || par.XMSSWorkers != 0 {
				t.Fatal("unexpected parameters")
			}
			if (par.H-par.Hprime) > 64 || par.K*par.T > 1<<31 {
				t.Fatal("index overflow")
			}
			msg := []byte("Test document")
			// Separate randomly generated key pair per profile.
			sk, pk := Spx_keygen(seq)
			reference := Spx_sign(seq, msg, sk)
			result := Spx_sign(par, msg, sk)
			digest := par.Tweak.Hmsg(result.R, pk.PKseed, pk.PKroot, msg)
			if len(digest) != v.digestBytes {
				t.Fatalf("Hmsg length: %d", len(digest))
			}
			expected, err := reference.SerializeSignature()
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := result.SerializeSignature()
			if err != nil {
				t.Fatal(err)
			}
			if len(encoded) != v.signatureBytes || !bytes.Equal(expected, encoded) {
				t.Fatal("signature length or sequential equivalence mismatch")
			}
			decoded, err := DeserializeSignature(par, encoded)
			if err != nil {
				t.Fatal(err)
			}
			if !Spx_verify(par, msg, decoded, pk) || !Spx_verify(seq, msg, decoded, pk) || !Spx_verify(par, msg, reference, pk) {
				t.Fatal("valid signature rejected")
			}
			if Spx_verify(par, []byte("Modified document"), decoded, pk) {
				t.Fatal("modified message accepted")
			}
			// Change one bit in each serialized component, independently.
			for _, offset := range []int{0, par.N, 2 * par.N, par.N + par.K*(par.A+1)*par.N, par.N + par.K*(par.A+1)*par.N + par.Len*par.N} {
				bad := bytes.Clone(encoded)
				bad[offset] ^= 1
				sig, err := DeserializeSignature(par, bad)
				if err != nil {
					t.Fatal(err)
				}
				if Spx_verify(par, msg, sig, pk) {
					t.Fatalf("tampered signature accepted at offset %d", offset)
				}
			}
			for _, other := range securityProfiles {
				if other.name != v.name {
					if _, err := DeserializeSignature(other.params(false, 1), encoded); err == nil {
						t.Fatalf("wrong profile length accepted: %s", other.name)
					}
				}
			}
			// Also verify the actual randomized mode used by the application.
			randomized := v.params(true, 8)
			if !Spx_verify(randomized, msg, Spx_sign(randomized, msg, sk), pk) {
				t.Fatal("randomized signature rejected")
			}
			fmt.Printf("Profile=%s k=%d a=%d HmsgBytes=%d SignatureBytes=%d PASS\n", v.name, v.k, v.a, len(digest), len(encoded))
		})
	}
}

func BenchmarkSecurityProfiles(b *testing.B) {
	for _, v := range securityProfiles {
		b.Run(v.name, func(b *testing.B) {
			p := v.params(true, runtime.GOMAXPROCS(0))
			msg := []byte("Test document")
			b.Run("Keygen", func(b *testing.B) {
				var sk *SPHINCS_SK
				var pk *SPHINCS_PK
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					sk, pk = Spx_keygen(p)
				}
				b.StopTimer()
				if sk == nil || pk == nil {
					b.Fatal("key generation failed")
				}
			})
			b.Run("Sign", func(b *testing.B) {
				sk, pk := Spx_keygen(p)
				var sig *SPHINCS_SIG
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					sig = Spx_sign(p, msg, sk)
				}
				b.StopTimer()
				if sig == nil || !Spx_verify(p, msg, sig, pk) {
					b.Fatal("signature rejected")
				}
			})
			b.Run("Verify", func(b *testing.B) {
				sk, pk := Spx_keygen(p)
				sig := Spx_sign(p, msg, sk)
				if !Spx_verify(p, msg, sig, pk) {
					b.Fatal("initial signature rejected")
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if !Spx_verify(p, msg, sig, pk) {
						b.Fatal("signature rejected")
					}
				}
			})
		})
	}
}
